import UniformBelowStreamLayout

set_option autoImplicit false
set_option Elab.async false

/-! The full report trace has the same finite law on padded tables and on a
single stream that advances by the actual number of words consumed. -/
namespace Cryptopals.UniformBelowStreamEquiv

open UniformBelowSource (Sample)
open UniformBelowStreamLayout (Widths pack unpack rowReport)
variable {A : Type*}

private abbrev Words (A : Type*) (size : Nat) :=
  { words : List A // words.length = size }

private abbrev Rows (A : Type*) (rounds cap : Nat) :=
  { rows : List (List A) // rows.length = rounds ∧ Widths cap rows }

private def listEquiv (size : Nat) : (Fin size → A) ≃ Words A size where
  toFun f := ⟨List.ofFn f, List.length_ofFn⟩
  invFun words i := words.val[i.val]'(by simpa only [words.property] using i.isLt)
  left_inv f := by
    funext i
    exact List.getElem_ofFn ..
  right_inv words := by
    apply Subtype.ext
    apply List.ext_getElem
    · simp only [List.length_ofFn, words.property]
    · intro i left right
      simp only [List.getElem_ofFn]

private def tableEquiv (rounds cap : Nat) : (Fin rounds → Fin cap → A) ≃ Rows A rounds cap where
  toFun table := ⟨List.ofFn (fun i => List.ofFn (table i)), List.length_ofFn, by
    intro row member
    obtain ⟨i, rfl⟩ := List.mem_ofFn.mp member
    exact List.length_ofFn⟩
  invFun rows i j :=
    let inside : i.val < rows.val.length := by simpa only [rows.property.1] using i.isLt
    let row := rows.val[i.val]'inside
    row[j.val]'(by
      have width := rows.property.2 row (List.getElem_mem inside)
      simpa only [width] using j.isLt)
  left_inv table := by
    funext i j
    simp only [List.getElem_ofFn]
  right_inv rows := by
    apply Subtype.ext
    apply List.ext_getElem
    · simp only [List.length_ofFn, rows.property.1]
    · intro i left right
      simp only [List.getElem_ofFn]
      apply List.ext_getElem
      · rw [List.length_ofFn, rows.property.2 _ (List.getElem_mem right)]
      · intro j first second
        simp only [List.getElem_ofFn]

private def packingEquiv (encode : A → Nat) (bound rounds cap : Nat) :
    Rows A rounds cap ≃ Words A (cap * rounds) where
  toFun rows := ⟨pack encode bound cap rows.val, by
    rw [UniformBelowStreamLayout.packed_length encode bound cap rows.val rows.property.2, rows.property.1]⟩
  invFun words := ⟨unpack encode bound cap rounds words.val,
    UniformBelowStreamLayout.unpacked_shape encode bound cap rounds words.val words.property⟩
  left_inv rows := Subtype.ext (by
    change unpack encode bound cap rounds (pack encode bound cap rows.val) = rows.val
    calc
      _ = unpack encode bound cap rows.val.length (pack encode bound cap rows.val) :=
        congrArg (fun count => unpack encode bound cap count (pack encode bound cap rows.val))
          rows.property.1.symm
      _ = _ := UniformBelowStreamLayout.unpack_pack encode bound cap rows.val rows.property.2)
  right_inv words := Subtype.ext
    (UniformBelowStreamLayout.pack_unpack encode bound cap rounds words.val words.property)

def relayout (encode : A → Nat) (bound rounds cap : Nat) :
    (Fin rounds → Fin cap → A) ≃ (Fin (cap * rounds) → A) :=
  (tableEquiv rounds cap).trans ((packingEquiv encode bound rounds cap).trans (listEquiv _).symm)

def tableTrace (encode : A → Nat) (bound rounds cap : Nat) (table : Fin rounds → Fin cap → A) :
    List Sample :=
  List.ofFn (rowReport encode bound cap ∘ fun row => List.ofFn (table row))

def streamTrace (encode : A → Nat) (bound rounds cap : Nat) (stream : Fin (cap * rounds) → A) :
    List Sample :=
  (UniformBelowSchedule.run (List.replicate rounds ⟨bound, cap⟩) ((List.ofFn stream).map encode)).outputs

theorem trace_preserved (encode : A → Nat) (bound rounds cap : Nat) (table : Fin rounds → Fin cap → A) :
    streamTrace encode bound rounds cap (relayout encode bound rounds cap table) =
      tableTrace encode bound rounds cap table := by
  let rows := tableEquiv rounds cap table
  have packed := congrArg Subtype.val ((listEquiv (A := A) (cap * rounds)).apply_symm_apply
    (packingEquiv encode bound rounds cap rows))
  change List.ofFn (relayout encode bound rounds cap table) = pack encode bound cap rows.val at packed
  unfold streamTrace
  rw [packed]
  have trace := UniformBelowStreamLayout.packed_trace encode bound cap rows.val rows.property.2 []
  rw [List.append_nil, rows.property.1] at trace
  simpa only [rows, tableEquiv, Equiv.coe_fn_mk, tableTrace, List.map_ofFn] using trace

theorem stream_event_card (encode : A → Nat) (bound rounds cap : Nat) (event : List Sample → Prop) :
    Nat.card { stream : Fin (cap * rounds) → A // event (streamTrace encode bound rounds cap stream) } =
      Nat.card { table : Fin rounds → Fin cap → A // event (tableTrace encode bound rounds cap table) } := by
  symm
  apply Nat.card_congr
  exact (relayout encode bound rounds cap).subtypeEquiv fun table => by rw [trace_preserved]

end Cryptopals.UniformBelowStreamEquiv
