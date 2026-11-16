import UniformBelowProduct

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.UniformBelowTransfer
open UniformBelowCounting UniformBelowProduct

noncomputable def failedAt (bound space attempts requests : Nat) (index : Fin requests) :
    Finset (Tables space attempts requests) := by
  classical
  exact Fintype.piFinset (fun current =>
    if current = index then exhausted bound space attempts else Finset.univ)

theorem failed_at_mem (bound space attempts requests : Nat) (index : Fin requests)
    (words : Tables space attempts requests) :
    words ∈ failedAt bound space attempts requests index ↔
      outputs bound space attempts requests words index = none := by
  classical
  rw [failedAt, Fintype.mem_piFinset]
  constructor
  · intro member
    simpa only [ite_true, exhausted, Finset.mem_filter, Finset.mem_univ, true_and, outputs] using member index
  · intro absent current
    by_cases same : current = index
    · subst current
      simpa only [ite_true, exhausted, Finset.mem_filter, Finset.mem_univ, true_and, outputs] using absent
    · simp only [same, ite_false, Finset.mem_univ]

theorem failed_at_card (bound space attempts requests : Nat) (within : bound ≤ space)
    (index : Fin requests) :
    (failedAt bound space attempts requests index).card =
      (space - bound) ^ attempts * (space ^ attempts) ^ (requests - 1) := by
  classical
  let count := fun current : Fin requests =>
    (if current = index then exhausted bound space attempts else
      (Finset.univ : Finset (Fin attempts → Fin space))).card
  change (Fintype.piFinset (fun current =>
    if current = index then exhausted bound space attempts else Finset.univ)).card = _
  rw [Fintype.card_piFinset]
  change (∏ current : Fin requests, count current) = _
  rw [← Finset.mul_prod_erase Finset.univ count (Finset.mem_univ index)]
  have others : (∏ current ∈ (Finset.univ : Finset (Fin requests)).erase index, count current) =
      (space ^ attempts) ^ (requests - 1) := by
    calc
      _ = ∏ _current ∈ (Finset.univ : Finset (Fin requests)).erase index, space ^ attempts := by
        apply Finset.prod_congr rfl
        intro current member
        have different := (Finset.mem_erase.mp member).1
        simp only [count, different, ite_false, Finset.card_univ, Fintype.card_fun, Fintype.card_fin]
      _ = _ := by simp
  rw [others]
  simp only [count, ite_true, exhaustion_count bound space attempts within]

noncomputable def anyFailure (bound space attempts requests : Nat) :
    Finset (Tables space attempts requests) := by
  classical
  exact Finset.univ.biUnion (failedAt bound space attempts requests)

theorem any_failure_mem (bound space attempts requests : Nat)
    (words : Tables space attempts requests) :
    words ∈ anyFailure bound space attempts requests ↔
      ∃ index, outputs bound space attempts requests words index = none := by
  classical
  simp only [anyFailure, Finset.mem_biUnion, Finset.mem_univ, true_and, failed_at_mem]

theorem failure_count (bound space attempts requests : Nat) (within : bound ≤ space) :
    (anyFailure bound space attempts requests).card ≤
      requests * (space - bound) ^ attempts * (space ^ attempts) ^ (requests - 1) := by
  classical
  calc
    _ ≤ ∑ index : Fin requests, (failedAt bound space attempts requests index).card :=
      Finset.card_biUnion_le
    _ = _ := by simp only [failed_at_card bound space attempts requests within]; simp [Nat.mul_assoc]

theorem raw_source_card (space attempts requests : Nat) :
    Fintype.card (Tables space attempts requests) = space ^ (attempts * requests) := by
  simp only [Tables, Fintype.card_fun, Fintype.card_fin, pow_mul]

/-- Any ideal accepted-tuple failure allocation transports to the actual
    bounded first-acceptance outputs; sampler rejection is charged separately. -/
theorem selected_budget (bound space attempts requests bits : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (selected : Finset (Fin requests → Fin bound))
    (ideal : selected.card * 2 ^ bits ≤ bound ^ requests) :
    (selectedEvent bound space attempts requests selected).card * 2 ^ bits ≤
      space ^ (attempts * requests) := by
  classical
  have mass := source_mass bound space attempts within positive
  have massBound : bound * multiplicity bound space attempts positive ≤ space ^ attempts := by omega
  rw [selected_event_card bound space attempts requests within positive]
  calc
    _ = (selected.card * 2 ^ bits) * multiplicity bound space attempts positive ^ requests := by ac_rfl
    _ ≤ bound ^ requests * multiplicity bound space attempts positive ^ requests :=
      Nat.mul_le_mul_right _ ideal
    _ = (bound * multiplicity bound space attempts positive) ^ requests := (mul_pow _ _ _).symm
    _ ≤ (space ^ attempts) ^ requests := Nat.pow_le_pow_left massBound requests
    _ = _ := (pow_mul _ _ _).symm

theorem failure_budget (bound space attempts requests bits : Nat) (within : bound ≤ space)
    (single : requests * (space - bound) ^ attempts * 2 ^ bits ≤ space ^ attempts) :
    (anyFailure bound space attempts requests).card * 2 ^ bits ≤
      space ^ (attempts * requests) := by
  cases requests with
  | zero => simp [anyFailure]
  | succ requests =>
    have counted := Nat.mul_le_mul_right (2 ^ bits)
      (failure_count bound space attempts (requests + 1) within)
    calc
      _ ≤ ((requests + 1) * (space - bound) ^ attempts *
          (space ^ attempts) ^ (requests + 1 - 1)) * 2 ^ bits := counted
      _ = ((requests + 1) * (space - bound) ^ attempts * 2 ^ bits) *
          (space ^ attempts) ^ requests := by simp only [Nat.add_sub_cancel]; ac_rfl
      _ ≤ space ^ attempts * (space ^ attempts) ^ requests := Nat.mul_le_mul_right _ single
      _ = _ := by rw [Nat.mul_comm, ← pow_succ, ← pow_mul]

/-- Two equal half-allocations cover the whole union, without division or
    a hidden condition that a sampler happened to accept. -/
theorem two_half_union {Source : Type} [DecidableEq Source]
    (first second : Finset Source) (bits total : Nat)
    (firstBound : first.card * 2 ^ (bits + 1) ≤ total)
    (secondBound : second.card * 2 ^ (bits + 1) ≤ total) :
    (first ∪ second).card * 2 ^ bits ≤ total := by
  have sumBound := Nat.add_le_add firstBound secondBound
  have twice : 2 * ((first.card + second.card) * 2 ^ bits) ≤ 2 * total := by
    calc
      _ = first.card * 2 ^ (bits + 1) + second.card * 2 ^ (bits + 1) := by
        rw [pow_succ, Nat.add_mul, Nat.mul_add]
        ac_rfl
      _ ≤ total + total := sumBound
      _ = _ := by omega
  have summed := Nat.le_of_mul_le_mul_left twice (by decide : 0 < (2 : Nat))
  exact (Nat.mul_le_mul_right _ (Finset.card_union_le first second)).trans summed

theorem whole_budget (bound space attempts requests bits : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (selected : Finset (Fin requests → Fin bound))
    (ideal : selected.card * 2 ^ (bits + 1) ≤ bound ^ requests)
    (single : requests * (space - bound) ^ attempts * 2 ^ (bits + 1) ≤ space ^ attempts) :
    (anyFailure bound space attempts requests ∪
      selectedEvent bound space attempts requests selected).card * 2 ^ bits ≤
        space ^ (attempts * requests) := by
  classical
  exact two_half_union _ _ bits _ (failure_budget bound space attempts requests (bits + 1) within single)
    (selected_budget bound space attempts requests (bits + 1) within positive selected ideal)

end Cryptopals.UniformBelowTransfer
