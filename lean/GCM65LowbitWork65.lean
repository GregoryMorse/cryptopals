import GCM64SelectedEffect

set_option autoImplicit false

/-! Exact iteration count of the bounded low-bit-clearing loop used by the
host row-provenance replay and cached tweak-delta evaluation. -/
namespace Cryptopals.GCM65LowbitWork65

open Cryptopals.GCM64SelectedEffect

def selectedCount {width : Nat} (mask : BitVec width) : Nat :=
  ∑ index : Fin width, (mask.getLsbD index.val).toNat

theorem selected_count_le_width {width : Nat} (mask : BitVec width) :
    selectedCount mask ≤ width := by
  unfold selectedCount
  calc
    (∑ index : Fin width, (mask.getLsbD index.val).toNat) ≤
        ∑ _index : Fin width, 1 := by
      apply Finset.sum_le_sum
      intro index _
      cases mask.getLsbD index.val <;> simp
    _ = width := by simp

theorem clear_lowbit_count {width : Nat} (mask : BitVec width)
    (nonzero : mask ≠ 0) :
    selectedCount (mask ^^^ (mask &&& -mask)) + 1 = selectedCount mask := by
  let chosen : Fin width := ⟨mask.ctz.toNat, by
    simpa [BitVec.lt_def] using
      (BitVec.ctz_lt_iff_ne_zero (x := mask)).mpr nonzero⟩
  have perBit (index : Fin width) :
      ((mask ^^^ (mask &&& -mask)).getLsbD index.val).toNat +
        (if index = chosen then 1 else 0) =
      (mask.getLsbD index.val).toNat := by
    rw [clear_lowbit_bit mask nonzero index]
    by_cases same : index = chosen
    · subst index
      have bitOne := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
      simp [chosen, bitOne]
    · have different : index.val ≠ mask.ctz.toNat :=
        fun equal => same (Fin.ext equal)
      simp [same, different]
  calc
    selectedCount (mask ^^^ (mask &&& -mask)) + 1 =
        ∑ index : Fin width,
          (((mask ^^^ (mask &&& -mask)).getLsbD index.val).toNat +
            if index = chosen then 1 else 0) := by
      unfold selectedCount
      rw [Finset.sum_add_distrib]
      simp
    _ = selectedCount mask := by
      unfold selectedCount
      apply Finset.sum_congr rfl
      intro index _
      exact perBit index

def lowbitSteps {width : Nat} (mask : BitVec width) : Nat :=
  if zero : mask = 0 then 0 else
    1 + lowbitSteps (mask ^^^ (mask &&& -mask))
termination_by selectedCount mask
decreasing_by
  have decrease := clear_lowbit_count mask zero
  omega

theorem lowbit_steps_eq_selected_count {width : Nat} (mask : BitVec width) :
    lowbitSteps mask = selectedCount mask := by
  have main : ∀ n (current : BitVec width),
      selectedCount current = n → lowbitSteps current = n := by
    intro n
    induction n using Nat.strong_induction_on with
    | h n ih =>
      intro current size
      by_cases zero : current = 0
      · subst current
        simp [lowbitSteps, selectedCount] at size ⊢
        exact size
      · have decrease := clear_lowbit_count current zero
        let cleared := current ^^^ (current &&& -current)
        have smaller : selectedCount cleared < n := by
          dsimp only [cleared]
          omega
        have recursion := ih (selectedCount cleared) smaller cleared rfl
        rw [lowbitSteps]
        simp only [zero, dite_false]
        change 1 + lowbitSteps cleared = n
        change selectedCount cleared + 1 = selectedCount current at decrease
        omega
  exact main (selectedCount mask) mask rfl

theorem lowbit_steps_le_width {width : Nat} (mask : BitVec width) :
    lowbitSteps mask ≤ width := by
  rw [lowbit_steps_eq_selected_count]
  exact selected_count_le_width mask

theorem source_delta_steps_cap (mask : BitVec 2176) :
    lowbitSteps mask ≤ 2176 := lowbit_steps_le_width mask

/-- The full-rank provenance certificate has 2,176 pivot masks. Each source
low-bit loop replays at most 2,176 selected rows. -/
def provenanceVisits (masks : Fin 2176 → Nat) : Nat :=
  ∑ pivot : Fin 2176, lowbitSteps (BitVec.ofNat 2176 (masks pivot))

theorem provenance_visits_cap (masks : Fin 2176 → Nat) :
    provenanceVisits masks ≤ 4734976 := by
  unfold provenanceVisits
  have bound :
      (∑ pivot : Fin 2176, lowbitSteps (BitVec.ofNat 2176 (masks pivot))) ≤
        ∑ _pivot : Fin 2176, 2176 := by
    apply Finset.sum_le_sum
    intro pivot _
    exact source_delta_steps_cap _
  norm_num at bound ⊢
  exact bound

/-- Every cached Boolean query computes at most one previously unseen delta.
The list overcounts cache hits, which therefore cannot weaken this bound. -/
def deltaVisits (deltas : List (BitVec 2176)) : Nat :=
  (deltas.map lowbitSteps).sum

theorem delta_visits_le_length (deltas : List (BitVec 2176)) :
    deltaVisits deltas ≤ deltas.length * 2176 := by
  induction deltas with
  | nil => simp [deltaVisits]
  | cons head tail ih =>
      simp only [deltaVisits, List.map_cons, List.sum_cons, List.length_cons] at ih ⊢
      have headBound := source_delta_steps_cap head
      omega

theorem fallback_delta_visits_cap (deltas : List (BitVec 2176))
    (queries : deltas.length ≤ 16646018) :
    deltaVisits deltas ≤ 36221735168 := by
  have visits := delta_visits_le_length deltas
  omega

end Cryptopals.GCM65LowbitWork65
