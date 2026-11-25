import UniformBelowTransfer
import Mathlib.Algebra.BigOperators.Group.Finset.Piecewise
import Mathlib.Data.Finset.Powerset

set_option autoImplicit false

namespace Cryptopals.PaddingSharedSamplerTail47

open UniformBelowCounting UniformBelowProduct UniformBelowTransfer

abbrev SharedBlocks (space trials : Nat) := Tables space 3 (2 * trials)

noncomputable def failedOn (bound space trials : Nat)
    (subset : Finset (Fin (2 * trials))) : Finset (SharedBlocks space trials) := by
  classical
  exact Fintype.piFinset (fun index =>
    if index ∈ subset then exhausted bound space 3 else Finset.univ)

theorem failed_on_mem (bound space trials : Nat)
    (subset : Finset (Fin (2 * trials))) (words : SharedBlocks space trials) :
    words ∈ failedOn bound space trials subset ↔
      ∀ index ∈ subset, words index ∈ exhausted bound space 3 := by
  classical
  rw [failedOn, Fintype.mem_piFinset]
  constructor
  · intro all index member
    simpa only [member, ite_true] using all index
  · intro all index
    by_cases member : index ∈ subset
    · simpa only [member, ite_true] using all index member
    · simp only [member, ite_false, Finset.mem_univ]

theorem failed_on_card (bound space trials : Nat)
    (subset : Finset (Fin (2 * trials)))
    (within : bound ≤ space) (subsetSize : subset.card = trials) :
    (failedOn bound space trials subset).card =
      ((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials := by
  classical
  have complementSize : subsetᶜ.card = trials := by
    rw [Finset.card_compl, subsetSize]
    simp
    omega
  have selected : (Finset.univ : Finset (Fin (2 * trials))).filter
      (fun index => index ∈ subset) = subset := by ext index; simp
  have unselected : (Finset.univ : Finset (Fin (2 * trials))).filter
      (fun index => index ∉ subset) = subsetᶜ := by ext index; simp
  change (Fintype.piFinset (fun index : Fin (2 * trials) =>
    if index ∈ subset then exhausted bound space 3 else Finset.univ)).card = _
  rw [Fintype.card_piFinset]
  have cardEach (index : Fin (2 * trials)) :
      (if index ∈ subset then exhausted bound space 3 else
        (Finset.univ : Finset (Fin 3 → Fin space))).card =
          if index ∈ subset then (space - bound) ^ 3 else space ^ 3 := by
    split
    · simp only [exhaustion_count bound space 3 within]
    · simp only [Finset.card_univ, Fintype.card_fun, Fintype.card_fin]
  simp_rw [cardEach]
  rw [Finset.prod_ite]
  rw [selected, unselected]
  simp [subsetSize, complementSize]

noncomputable def failedSet (bound space trials : Nat)
    (words : SharedBlocks space trials) : Finset (Fin (2 * trials)) := by
  classical
  exact Finset.univ.filter (fun index => words index ∈ exhausted bound space 3)

noncomputable def manyFailed (bound space trials : Nat) :
    Finset (SharedBlocks space trials) := by
  classical
  exact Finset.univ.filter (fun words => trials ≤ (failedSet bound space trials words).card)

theorem many_failed_covered (bound space trials : Nat) :
    manyFailed bound space trials ⊆
      ((Finset.univ : Finset (Fin (2 * trials))).powersetCard trials).biUnion
        (failedOn bound space trials) := by
  classical
  intro words member
  have many : trials ≤ (failedSet bound space trials words).card :=
    (Finset.mem_filter.mp member).2
  obtain ⟨subset, contained, size⟩ := Finset.exists_subset_card_eq many
  apply Finset.mem_biUnion.mpr
  refine ⟨subset, ?_, ?_⟩
  · exact Finset.mem_powersetCard.mpr
      ⟨contained.trans (Finset.filter_subset _ _), size⟩
  · apply (failed_on_mem bound space trials subset words).mpr
    intro index indexMember
    exact (Finset.mem_filter.mp (contained indexMember)).2

theorem subset_count_le (trials : Nat) :
    ((Finset.univ : Finset (Fin (2 * trials))).powersetCard trials).card ≤
      2 ^ (2 * trials) := by
  classical
  rw [Finset.powersetCard_eq_filter]
  exact (Finset.card_le_card (Finset.filter_subset _ _)).trans (by simp)

theorem many_failed_count_le (bound space trials : Nat)
    (within : bound ≤ space) :
    (manyFailed bound space trials).card ≤
      2 ^ (2 * trials) *
        (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials) := by
  classical
  let subsets := (Finset.univ : Finset (Fin (2 * trials))).powersetCard trials
  have covered : manyFailed bound space trials ⊆
      subsets.biUnion (failedOn bound space trials) :=
    many_failed_covered bound space trials
  have each : ∀ subset ∈ subsets,
      (failedOn bound space trials subset).card =
        ((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials := by
    intro subset member
    exact failed_on_card bound space trials subset within
      (Finset.mem_powersetCard.mp member).2
  calc
    (manyFailed bound space trials).card ≤
        (subsets.biUnion (failedOn bound space trials)).card :=
      Finset.card_le_card covered
    _ ≤ ∑ subset ∈ subsets, (failedOn bound space trials subset).card :=
      Finset.card_biUnion_le
    _ = subsets.card *
        (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials) := by
      calc
        _ = ∑ _subset ∈ subsets,
            (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials) := by
          apply Finset.sum_congr rfl
          intro subset member
          exact each subset member
        _ = _ := by simp
    _ ≤ 2 ^ (2 * trials) *
        (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials) :=
      Nat.mul_le_mul_right _ (subset_count_le trials)

/-- With `2*trials` independent three-word blocks, fewer than `trials`
successful blocks requires at least `trials` failed blocks. A union over
failed-block subsets gives a `2^-trials` finite-space upper bound, charging
only `6*trials` raw words rather than one large reserved block per request. -/
theorem many_failed_fraction_count (bound space trials : Nat)
    (within : bound ≤ space) (half : space ≤ 2 * bound) :
    (manyFailed bound space trials).card * 2 ^ trials ≤
      space ^ (6 * trials) := by
  have counted := many_failed_count_le bound space trials within
  have twiceBad : 2 * (space - bound) ≤ space := by omega
  have power := Nat.pow_le_pow_left twiceBad (3 * trials)
  have arithmetic :
      (2 ^ (2 * trials) *
        (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials)) *
          2 ^ trials ≤ space ^ (6 * trials) := by
    have powerTwo : 2 ^ (2 * trials) * 2 ^ trials = 2 ^ (3 * trials) := by
      rw [← pow_add]
      congr 1
      omega
    have powerBad : ((space - bound) ^ 3) ^ trials =
        (space - bound) ^ (3 * trials) := (pow_mul _ _ _).symm
    have powerSpace : (space ^ 3) ^ trials =
        space ^ (3 * trials) := (pow_mul _ _ _).symm
    calc
      _ = (2 ^ (2 * trials) * 2 ^ trials) *
          (((space - bound) ^ 3) ^ trials * (space ^ 3) ^ trials) := by ac_rfl
      _ = 2 ^ (3 * trials) *
          ((space - bound) ^ (3 * trials) * space ^ (3 * trials)) := by
        rw [powerTwo, powerBad, powerSpace]
      _ = (2 * (space - bound)) ^ (3 * trials) * space ^ (3 * trials) := by
        rw [mul_pow]
        ac_rfl
      _ ≤ space ^ (3 * trials) * space ^ (3 * trials) :=
        Nat.mul_le_mul_right _ power
      _ = space ^ (6 * trials) := by
        rw [← pow_add]
        congr 1
        omega
  exact (Nat.mul_le_mul_right _ counted).trans arithmetic

theorem many_failed_count_129 (bound space trials : Nat)
    (within : bound ≤ space) (half : space ≤ 2 * bound)
    (enough : 129 ≤ trials) :
    (manyFailed bound space trials).card * 2 ^ 129 ≤
      space ^ (6 * trials) := by
  have smallerPower : 2 ^ 129 ≤ 2 ^ trials :=
    Nat.pow_le_pow_right (by decide) enough
  exact (Nat.mul_le_mul_left _ smallerPower).trans
    (many_failed_fraction_count bound space trials within half)

/-- Outside the counted bad event, at least `trials` distinct three-word
blocks have a successful bounded-sampler output. This is the deterministic
completion half of a future shared-budget sampler. -/
theorem enough_successful_blocks (bound space trials : Nat)
    (words : SharedBlocks space trials)
    (good : words ∉ manyFailed bound space trials) :
    ∃ selected : Finset (Fin (2 * trials)), selected.card = trials ∧
      ∀ index ∈ selected, words index ∉ exhausted bound space 3 := by
  classical
  have fewFailures : (failedSet bound space trials words).card < trials := by
    by_contra notFew
    have many : trials ≤ (failedSet bound space trials words).card := by omega
    exact good (Finset.mem_filter.mpr ⟨Finset.mem_univ _, many⟩)
  have enough : trials ≤ (failedSet bound space trials words)ᶜ.card := by
    rw [Finset.card_compl]
    simp only [Fintype.card_fin]
    omega
  obtain ⟨selected, contained, size⟩ := Finset.exists_subset_card_eq enough
  refine ⟨selected, size, ?_⟩
  intro index member rowFailed
  have outside : index ∉ failedSet bound space trials words :=
    Finset.mem_compl.mp (contained member)
  exact outside (Finset.mem_filter.mpr ⟨Finset.mem_univ _, rowFailed⟩)

end Cryptopals.PaddingSharedSamplerTail47
