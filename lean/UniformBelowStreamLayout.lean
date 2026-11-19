import UniformBelowSchedule
import Mathlib.Data.List.OfFn

set_option autoImplicit false
set_option Elab.async false

/-! Move unused row suffixes behind the words that the sequential sampler
actually consumes. The inverse recovers the padding and every full row. -/
namespace Cryptopals.UniformBelowStreamLayout

open UniformBelowSource
variable {A : Type*}

def rowReport (encode : A → Nat) (bound cap : Nat) (row : List A) : Sample :=
  capped bound cap (row.map encode)

def Widths (cap : Nat) (rows : List (List A)) : Prop :=
  ∀ row ∈ rows, row.length = cap

def pack (encode : A → Nat) (bound cap : Nat) : List (List A) → List A
  | [] => []
  | row :: rest =>
      let used := (rowReport encode bound cap row).used
      row.take used ++ (pack encode bound cap rest ++ row.drop used)

def unpack (encode : A → Nat) (bound cap : Nat) : Nat → List A → List (List A)
  | 0, _ => []
  | remaining + 1, words =>
      let used := (rowReport encode bound cap words).used
      let tail := words.drop used
      (words.take used ++ tail.drop (cap * remaining)) ::
        unpack encode bound cap remaining (tail.take (cap * remaining))

private theorem used_bound (encode : A → Nat) (bound cap : Nat) (row : List A) :
    (rowReport encode bound cap row).used ≤ cap :=
  capped_words_le bound cap (row.map encode)

private theorem report_of_prefix (encode : A → Nat) (bound cap : Nat) (original changed : List A)
    (originalFits : cap ≤ original.length) (changedFits : cap ≤ changed.length)
    (same : changed.take (rowReport encode bound cap original).used =
      original.take (rowReport encode bound cap original).used) :
    rowReport encode bound cap changed = rowReport encode bound cap original := by
  apply UniformBelowStoppedWindow.sample_prefix_determines
  · simp only [List.length_take, List.length_map, Nat.min_eq_left changedFits, Nat.min_eq_left originalFits]
  · change ((changed.map encode).take cap).take (rowReport encode bound cap original).used =
      ((original.map encode).take cap).take (rowReport encode bound cap original).used
    simp only [List.take_take, Nat.min_eq_left (used_bound encode bound cap original), ← List.map_take]
    exact congrArg (List.map encode) same

private theorem taken_length (encode : A → Nat) (bound cap : Nat) (words : List A)
    (fits : cap ≤ words.length) :
    (words.take (rowReport encode bound cap words).used).length = (rowReport encode bound cap words).used :=
  List.length_take_of_le ((used_bound encode bound cap words).trans fits)

private theorem front_report (encode : A → Nat) (bound cap : Nat) (row middle spare : List A)
    (width : row.length = cap) :
    let used := (rowReport encode bound cap row).used
    rowReport encode bound cap (row.take used ++ (middle ++ (row.drop used ++ spare))) =
      rowReport encode bound cap row := by
  let used := (rowReport encode bound cap row).used
  have size : (row.take used).length = used := taken_length encode bound cap row width.ge
  have fits : cap ≤ (row.take used ++ (middle ++ (row.drop used ++ spare))).length := by
    simp only [List.length_append, size, List.length_drop, width]
    omega
  exact report_of_prefix encode bound cap row _ width.ge fits (List.take_left' size)

theorem packed_length (encode : A → Nat) (bound cap : Nat) (rows : List (List A)) (widths : Widths cap rows) :
    (pack encode bound cap rows).length = cap * rows.length := by
  induction rows with
  | nil => simp [pack]
  | cons row rest ih =>
      have width := widths row List.mem_cons_self
      have restWidths : Widths cap rest := fun item member => widths item (List.mem_cons_of_mem row member)
      have within := used_bound encode bound cap row
      simp only [pack, List.length_append, List.length_cons, Nat.mul_succ, ih restWidths,
        taken_length encode bound cap row width.ge, List.length_drop, width]
      omega

private theorem slice_lengths (cap remaining used : Nat) (words : List A)
    (full : words.length = cap * (remaining + 1)) (within : used ≤ cap) :
    (words.take used).length = used ∧
      ((words.drop used).take (cap * remaining)).length = cap * remaining ∧
      (words.take used ++ (words.drop used).drop (cap * remaining)).length = cap := by
  rw [Nat.mul_succ] at full
  have firstFits : used ≤ words.length := by omega
  have middleFits : cap * remaining ≤ words.length - used := by omega
  simp only [List.length_take, List.length_drop, List.length_append,
    Nat.min_eq_left firstFits, Nat.min_eq_left middleFits, true_and]
  omega

theorem unpacked_shape (encode : A → Nat) (bound cap rounds : Nat) (words : List A)
    (full : words.length = cap * rounds) :
    (unpack encode bound cap rounds words).length = rounds ∧
      Widths cap (unpack encode bound cap rounds words) := by
  induction rounds generalizing words with
  | zero => simp [unpack, Widths]
  | succ remaining ih =>
      let used := (rowReport encode bound cap words).used
      let tail := words.drop used
      let row := words.take used ++ tail.drop (cap * remaining)
      let middle := tail.take (cap * remaining)
      obtain ⟨_, middleSize, rowSize⟩ := slice_lengths cap remaining used words full
        (used_bound encode bound cap words)
      obtain ⟨count, widths⟩ := ih middle middleSize
      change (row :: unpack encode bound cap remaining middle).length = remaining + 1 ∧
        Widths cap (row :: unpack encode bound cap remaining middle)
      refine ⟨by rw [List.length_cons, count], ?_⟩
      intro item member
      rcases List.mem_cons.mp member with same | later
      · exact same ▸ rowSize
      · exact widths item later

theorem unpack_pack (encode : A → Nat) (bound cap : Nat) (rows : List (List A)) (widths : Widths cap rows) :
    unpack encode bound cap rows.length (pack encode bound cap rows) = rows := by
  induction rows with
  | nil => rfl
  | cons row rest ih =>
      have width := widths row List.mem_cons_self
      have restWidths : Widths cap rest := fun item member => widths item (List.mem_cons_of_mem row member)
      have headSize := taken_length encode bound cap row width.ge
      have tailSize := packed_length encode bound cap rest restWidths
      have headRead :
          rowReport encode bound cap (pack encode bound cap (row :: rest)) = rowReport encode bound cap row := by
        simpa only [pack, List.append_nil] using
          front_report encode bound cap row (pack encode bound cap rest) [] width
      rw [List.length_cons, unpack, headRead]
      simp only [pack, List.take_left' headSize, List.drop_left' headSize,
        List.take_left' tailSize, List.drop_left' tailSize, List.take_append_drop, ih restWidths]

theorem pack_unpack (encode : A → Nat) (bound cap rounds : Nat) (words : List A)
    (full : words.length = cap * rounds) :
    pack encode bound cap (unpack encode bound cap rounds words) = words := by
  induction rounds generalizing words with
  | zero =>
      have empty : words = [] := List.length_eq_zero_iff.mp (by simpa using full)
      exact empty.symm
  | succ remaining ih =>
      let used := (rowReport encode bound cap words).used
      let first := words.take used
      let tail := words.drop used
      let middle := tail.take (cap * remaining)
      let spare := tail.drop (cap * remaining)
      let row := first ++ spare
      obtain ⟨firstSize, middleSize, rowSize⟩ := slice_lengths cap remaining used words full
        (used_bound encode bound cap words)
      have available : cap ≤ words.length := by rw [full, Nat.mul_succ]; omega
      have headRead : rowReport encode bound cap row = rowReport encode bound cap words :=
        report_of_prefix encode bound cap words row available rowSize.ge (List.take_left' firstSize)
      change pack encode bound cap (row :: unpack encode bound cap remaining middle) = words
      rw [pack, headRead]
      change row.take used ++ (pack encode bound cap (unpack encode bound cap remaining middle) ++ row.drop used) = words
      rw [show row.take used = first from List.take_left' firstSize,
        show row.drop used = spare from List.drop_left' firstSize, ih middle middleSize]
      simp only [first, middle, spare, tail, List.take_append_drop]

theorem packed_trace (encode : A → Nat) (bound cap : Nat) (rows : List (List A)) (widths : Widths cap rows)
    (spare : List A) :
    (UniformBelowSchedule.run (List.replicate rows.length ⟨bound, cap⟩)
      ((pack encode bound cap rows ++ spare).map encode)).outputs =
      rows.map (rowReport encode bound cap) := by
  induction rows generalizing spare with
  | nil => rfl
  | cons row rest ih =>
      have width := widths row List.mem_cons_self
      have restWidths : Widths cap rest := fun item member => widths item (List.mem_cons_of_mem row member)
      let used := (rowReport encode bound cap row).used
      have firstSize : (row.take used).length = used := taken_length encode bound cap row width.ge
      have headRead : capped bound cap ((pack encode bound cap (row :: rest) ++ spare).map encode) =
          rowReport encode bound cap row := by
        simpa only [pack, rowReport, List.append_assoc] using
          front_report encode bound cap row (pack encode bound cap rest) spare width
      have residual : (pack encode bound cap (row :: rest) ++ spare).drop used =
          pack encode bound cap rest ++ (row.drop used ++ spare) := by
        simp only [pack, List.append_assoc]
        exact List.drop_left' firstSize
      simp only [List.length_cons, List.replicate_succ, UniformBelowSchedule.run, headRead,
        ← List.map_drop, List.map_cons]
      change rowReport encode bound cap row ::
          (UniformBelowSchedule.run (List.replicate rest.length ⟨bound, cap⟩)
            (((pack encode bound cap (row :: rest) ++ spare).drop used).map encode)).outputs =
        rowReport encode bound cap row :: rest.map (rowReport encode bound cap)
      rw [residual, ih restWidths]

end Cryptopals.UniformBelowStreamLayout
