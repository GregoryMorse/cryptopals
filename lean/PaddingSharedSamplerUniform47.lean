import PaddingSharedSamplerTail47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedSamplerUniform47

open UniformBelowCounting UniformBelowProduct
open PaddingSharedSamplerTail47

/-- Prescribe accepted output values on a fixed set of three-word blocks.
Other blocks are unconstrained. -/
noncomputable def valueOn (bound space trials : Nat)
    (selected : Finset (Fin (2 * trials)))
    (values : Fin (2 * trials) → Fin bound) :
    Finset (SharedBlocks space trials) := by
  classical
  exact Fintype.piFinset (fun index =>
    if index ∈ selected then valueEvent bound space 3 (values index)
    else Finset.univ)

theorem value_on_mem (bound space trials : Nat)
    (selected : Finset (Fin (2 * trials)))
    (values : Fin (2 * trials) → Fin bound)
    (words : SharedBlocks space trials) :
    words ∈ valueOn bound space trials selected values ↔
      ∀ index ∈ selected,
        outputs bound space 3 (2 * trials) words index = some (values index).val := by
  classical
  rw [valueOn, Fintype.mem_piFinset]
  constructor
  · intro all index member
    have row := all index
    simp only [member, ite_true, valueEvent, Finset.mem_filter,
      Finset.mem_univ, true_and] at row
    exact row
  · intro all index
    by_cases member : index ∈ selected
    · simp only [member, ite_true, valueEvent, Finset.mem_filter,
        Finset.mem_univ, true_and]
      exact all index member
    · simp only [member, ite_false, Finset.mem_univ]

/-- Every prescribed accepted tuple on fixed block positions has exactly
the same raw-word multiplicity. This is the first uniformity component; the
positions chosen from a random success mask require a separate partition. -/
theorem value_on_card (bound space trials : Nat)
    (selected : Finset (Fin (2 * trials)))
    (values : Fin (2 * trials) → Fin bound)
    (within : bound ≤ space) (positive : 0 < bound) :
    (valueOn bound space trials selected values).card =
      (multiplicity bound space 3 positive) ^ selected.card *
        (space ^ 3) ^ (2 * trials - selected.card) := by
  classical
  have complementSize : selectedᶜ.card = 2 * trials - selected.card := by
    rw [Finset.card_compl]
    simp
  have selectedEq : (Finset.univ : Finset (Fin (2 * trials))).filter
      (fun index => index ∈ selected) = selected := by ext index; simp
  have unselectedEq : (Finset.univ : Finset (Fin (2 * trials))).filter
      (fun index => index ∉ selected) = selectedᶜ := by ext index; simp
  change (Fintype.piFinset (fun index : Fin (2 * trials) =>
    if index ∈ selected then valueEvent bound space 3 (values index)
    else Finset.univ)).card = _
  rw [Fintype.card_piFinset]
  have cardEach (index : Fin (2 * trials)) :
      (if index ∈ selected then valueEvent bound space 3 (values index)
        else (Finset.univ : Finset (Fin 3 → Fin space))).card =
          if index ∈ selected then multiplicity bound space 3 positive
          else space ^ 3 := by
    split
    · simp only [value_event_card bound space 3 within positive]
    · simp only [Finset.card_univ, Fintype.card_fun, Fintype.card_fin]
  simp_rw [cardEach]
  rw [Finset.prod_ite]
  rw [selectedEq, unselectedEq]
  simp [complementSize]

/-- The exact mask of blocks with a successful three-word sampler result. -/
noncomputable def exactMask (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) : Finset (SharedBlocks space trials) := by
  classical
  exact Fintype.piFinset (fun index =>
    if index ∈ mask then succeeded bound space 3 else exhausted bound space 3)

/-- Within a fixed success mask, prescribe values only on a chosen subset
of successful positions. -/
noncomputable def maskValueOn (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (values : selected → Fin bound) : Finset (SharedBlocks space trials) := by
  classical
  exact Fintype.piFinset (fun index =>
    if member : index ∈ selected then
      valueEvent bound space 3 (values ⟨index, member⟩)
    else if index ∈ mask then succeeded bound space 3
    else exhausted bound space 3)

/-- For a fixed success mask and selected positions, changing the selected
accepted values never changes the number of compatible raw-word arrays. -/
theorem mask_value_card_independent (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (first second : selected → Fin bound)
    (within : bound ≤ space) (positive : 0 < bound) :
    (maskValueOn bound space trials mask selected first).card =
      (maskValueOn bound space trials mask selected second).card := by
  classical
  change (Fintype.piFinset (fun index : Fin (2 * trials) =>
    if member : index ∈ selected then
      valueEvent bound space 3 (first ⟨index, member⟩)
    else if index ∈ mask then succeeded bound space 3
    else exhausted bound space 3)).card = _
  rw [Fintype.card_piFinset]
  change _ = (Fintype.piFinset (fun index : Fin (2 * trials) =>
    if member : index ∈ selected then
      valueEvent bound space 3 (second ⟨index, member⟩)
    else if index ∈ mask then succeeded bound space 3
    else exhausted bound space 3)).card
  rw [Fintype.card_piFinset]
  apply Finset.prod_congr rfl
  intro index _
  by_cases member : index ∈ selected
  · simp only [member, dite_true,
      value_event_card bound space 3 within positive]
  · simp only [member, dite_false]

end Cryptopals.PaddingSharedSamplerUniform47
