import UniformBelowCounting

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.UniformBelowProduct
open UniformBelowSource UniformBelowCounting

abbrev Tables (space attempts requests : Nat) := Fin requests → Fin attempts → Fin space

/-- Independent fixed-size source blocks; the executable row readout is the
    already checked manual first-acceptance sampler. -/
def outputs (bound space attempts requests : Nat) (words : Tables space attempts requests) :
    Fin requests → Option Nat := fun index => (tableSample bound space attempts (words index)).answer

noncomputable def tupleFiber (bound space attempts requests : Nat)
    (values : Fin requests → Fin bound) : Finset (Tables space attempts requests) :=
  Fintype.piFinset (fun index => valueEvent bound space attempts (values index))

theorem tuple_fiber_mem (bound space attempts requests : Nat)
    (values : Fin requests → Fin bound) (words : Tables space attempts requests) :
    words ∈ tupleFiber bound space attempts requests values ↔
      ∀ index, outputs bound space attempts requests words index = some (values index).val := by
  classical
  simp only [tupleFiber, Fintype.mem_piFinset, valueEvent, Finset.mem_filter,
    Finset.mem_univ, true_and, outputs]

theorem tuple_fiber_card (bound space attempts requests : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (values : Fin requests → Fin bound) :
    (tupleFiber bound space attempts requests values).card =
      multiplicity bound space attempts positive ^ requests := by
  classical
  simp only [tupleFiber, Fintype.card_piFinset,
    value_event_card bound space attempts within positive]
  simp

theorem tuple_fibers_disjoint (bound space attempts requests : Nat)
    (first second : Fin requests → Fin bound) (different : first ≠ second) :
    Disjoint (tupleFiber bound space attempts requests first)
      (tupleFiber bound space attempts requests second) := by
  classical
  apply Finset.disjoint_left.mpr
  intro words before after
  apply different
  funext index
  apply Fin.ext
  have firstRead := (tuple_fiber_mem bound space attempts requests first words).mp before index
  have secondRead := (tuple_fiber_mem bound space attempts requests second words).mp after index
  exact Option.some.inj (firstRead.symm.trans secondRead)

noncomputable def selectedEvent (bound space attempts requests : Nat)
    (selected : Finset (Fin requests → Fin bound)) : Finset (Tables space attempts requests) :=
  selected.biUnion (tupleFiber bound space attempts requests)

theorem selected_event_mem (bound space attempts requests : Nat)
    (selected : Finset (Fin requests → Fin bound)) (words : Tables space attempts requests) :
    words ∈ selectedEvent bound space attempts requests selected ↔
      ∃ values ∈ selected, ∀ index,
        outputs bound space attempts requests words index = some (values index).val := by
  classical
  simp only [selectedEvent, Finset.mem_biUnion, tuple_fiber_mem]

theorem selected_event_card (bound space attempts requests : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (selected : Finset (Fin requests → Fin bound)) :
    (selectedEvent bound space attempts requests selected).card =
      selected.card * multiplicity bound space attempts positive ^ requests := by
  classical
  have disjoint : (selected : Set (Fin requests → Fin bound)).PairwiseDisjoint
      (tupleFiber bound space attempts requests) := by
    intro first _ second _ different
    exact tuple_fibers_disjoint bound space attempts requests first second different
  rw [selectedEvent, Finset.card_biUnion disjoint]
  simp only [tuple_fiber_card bound space attempts requests within positive]
  simp

noncomputable def allSuccess (bound space attempts requests : Nat) :
    Finset (Tables space attempts requests) :=
  Fintype.piFinset (fun _ => succeeded bound space attempts)

theorem all_success_mem (bound space attempts requests : Nat)
    (words : Tables space attempts requests) :
    words ∈ allSuccess bound space attempts requests ↔
      ∀ index, outputs bound space attempts requests words index ≠ none := by
  classical
  simp only [allSuccess, Fintype.mem_piFinset, succeeded, Finset.mem_filter,
    Finset.mem_univ, true_and, outputs]

theorem all_success_card (bound space attempts requests : Nat) (within : bound ≤ space)
    (positive : 0 < bound) :
    (allSuccess bound space attempts requests).card =
      (bound * multiplicity bound space attempts positive) ^ requests := by
  classical
  simp only [allSuccess, Fintype.card_piFinset, success_count bound space attempts within positive]
  simp

theorem all_success_partition (bound space attempts requests : Nat) :
    allSuccess bound space attempts requests =
      selectedEvent bound space attempts requests Finset.univ := by
  classical
  ext words
  rw [all_success_mem, selected_event_mem]
  constructor
  · intro success
    have each : ∀ index : Fin requests, ∃ value : Fin bound,
        outputs bound space attempts requests words index = some value.val := by
      intro index
      cases found : outputs bound space attempts requests words index with
      | none => exact False.elim (success index found)
      | some value =>
        have range := answer_in_range bound ((List.ofFn (words index)).map Fin.val) value found
        exact ⟨⟨value, range⟩, rfl⟩
    choose values found using each
    exact ⟨values, Finset.mem_univ _, found⟩
  · rintro ⟨values, _, found⟩ index
    rw [found index]
    exact Option.some_ne_none _

/-- Exact IID accepted-tuple law, without dividing by a potentially zero mass.
    Each tuple has equal multiplicity; independence is derived, not a premise. -/
theorem conditional_uniform (bound space attempts requests : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (selected : Finset (Fin requests → Fin bound)) :
    (selectedEvent bound space attempts requests selected).card * bound ^ requests =
      selected.card * (allSuccess bound space attempts requests).card := by
  rw [selected_event_card bound space attempts requests within positive,
    all_success_card bound space attempts requests within positive, mul_pow]
  ac_rfl

theorem multiplicity_positive (bound space attempts : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (nonempty : 0 < attempts) :
    0 < multiplicity bound space attempts positive := by
  classical
  obtain ⟨rest, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : attempts ≠ 0)
  let zero : Fin space := ⟨0, Nat.lt_of_lt_of_le positive within⟩
  apply Finset.card_pos.mpr
  refine ⟨fun _ => zero, ?_⟩
  simp only [valueEvent, Finset.mem_filter, Finset.mem_univ, true_and]
  simp [tableSample, List.ofFn_succ, sample, zero, positive]

theorem all_success_positive (bound space attempts requests : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (nonempty : 0 < attempts) :
    0 < (allSuccess bound space attempts requests).card := by
  rw [all_success_card bound space attempts requests within positive]
  exact pow_pos (Nat.mul_pos positive (multiplicity_positive bound space attempts within positive nonempty)) _

/-- Blocks are reserved independently. All available words, including words
    discarded after an early acceptance, are charged to this source budget. -/
theorem available_word_count (attempts requests : Nat) :
    Fintype.card (Fin requests × Fin attempts) = requests * attempts := by
  simp

theorem used_word_count (bound space attempts requests : Nat)
    (words : Tables space attempts requests) :
    (∑ index : Fin requests, (tableSample bound space attempts (words index)).used) ≤
      requests * attempts := by
  calc
    _ ≤ ∑ _index : Fin requests, attempts :=
      Finset.sum_le_sum (fun index _ => table_words_le bound space attempts (words index))
    _ = _ := by simp

end Cryptopals.UniformBelowProduct
