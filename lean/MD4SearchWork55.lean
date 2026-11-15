import MD4HostSelector55

set_option autoImplicit false

/-! Count the actual reset-based selector's candidate evaluations and
incremental word edits. These units are not CPU time or complete modifier
work. The full preparation and final verifier have separate costs. -/
namespace Cryptopals.MD4SearchWork55

open MD4NaitoSearch55

structure Report where
  result : Option (Nat × Block)
  trials : Nat
  edits : Nat

def scan (block : Block) : List Nat → Block → Report
  | [], _ => ⟨none, 0, 0⟩
  | index :: rest, baseline =>
      let changed := trial baseline index
      let edits := (selectedInputBits index).length
      if tailAccepted changed then ⟨some (index, changed), 1, edits⟩
      else
        let later := scan block rest (MD4HostSelector55.restore block changed)
        ⟨later.result, later.trials + 1, later.edits + edits⟩

theorem scan_result (block : Block) (indices : List Nat) (baseline : Block) :
    (scan block indices baseline).result = MD4HostSelector55.hostScan block indices baseline := by
  induction indices generalizing baseline with
  | nil => rfl
  | cons index rest ih =>
      simp only [scan, MD4HostSelector55.hostScan]
      split
      · rfl
      · exact ih _

theorem scan_trials (block : Block) (indices : List Nat) (baseline : Block) :
    (scan block indices baseline).trials ≤ indices.length := by
  induction indices generalizing baseline with
  | nil => simp [scan]
  | cons index rest ih =>
      simp only [scan]
      split
      · simp
      · have bound := ih (MD4HostSelector55.restore block (trial baseline index))
        simpa only [List.length_cons] using Nat.add_le_add_right bound 1

theorem selected_input_count (index : Nat) : (selectedInputBits index).length ≤ 19 := by
  have filter_bound {α β : Type} (f : α → Option β) (values : List α) :
      (values.filterMap f).length ≤ values.length := by
    induction values with
    | nil => simp
    | cons head rest ih =>
        cases found : f head <;> simp [found] <;> omega
  exact (filter_bound _ _).trans (by decide)

theorem scan_edits (block : Block) (indices : List Nat) (baseline : Block) :
    (scan block indices baseline).edits ≤ 19 * (scan block indices baseline).trials := by
  induction indices generalizing baseline with
  | nil => simp [scan]
  | cons index rest ih =>
      have edits := selected_input_count index
      simp only [scan]
      split
      · simpa using edits
      · have bound := ih (MD4HostSelector55.restore block (trial baseline index))
        simp only [Nat.mul_add, Nat.mul_one]
        omega

theorem scan_exhaustion (block : Block) (indices : List Nat) (baseline : Block)
    (exhausted : (scan block indices baseline).result = none) :
    (scan block indices baseline).trials = indices.length := by
  induction indices generalizing baseline with
  | nil => rfl
  | cons index rest ih =>
      simp only [scan] at exhausted ⊢
      split at exhausted
      · contradiction
      · rename_i failed
        simp only [failed, Bool.false_eq_true, ↓reduceIte]
        exact congrArg Nat.succ (ih _ exhausted)

def select (block : Block) : Report :=
  if tailAccepted block then ⟨some (0, block), 0, 0⟩
  else scan block searchIndices block

theorem select_result (block : Block) :
    (select block).result = selectCandidate block := by
  rw [← MD4HostSelector55.host_selection_eq_model]
  simp only [select, MD4HostSelector55.hostSelection]
  split
  · rfl
  · exact scan_result block searchIndices block

theorem select_trials (block : Block) : (select block).trials ≤ 2 ^ 19 - 1 := by
  simp only [select]
  split
  · exact Nat.zero_le _
  · simpa only [search_index_count] using scan_trials block searchIndices block

theorem select_edits (block : Block) :
    (select block).edits ≤ 19 * (select block).trials := by
  simp only [select]
  split
  · simp
  · exact scan_edits block searchIndices block

theorem complete_tail_test_cap (block : Block) : 1 + (select block).trials ≤ 2 ^ 19 := by
  have bound := select_trials block
  omega

/-- A schedule price: 73 forward steps for the two literal tail reads;
43 forward/inverse steps for the source candidate's fixed prefixes/repair;
one additional forward step per selected incremental bit. Preparation,
verification and non-step operations are deliberately not in this unit. -/
def selectionStepPrice (block : Block) : Nat :=
  73 * (1 + (select block).trials) + 43 * (select block).trials + (select block).edits

theorem selection_schedule_bound (block : Block) :
    selectionStepPrice block ≤ 73 + 135 * (2 ^ 19 - 1) := by
  have trials := select_trials block
  have edits := select_edits block
  unfold selectionStepPrice
  omega

end Cryptopals.MD4SearchWork55
