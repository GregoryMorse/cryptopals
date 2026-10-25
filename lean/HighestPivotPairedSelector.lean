import HighestPivotScan

set_option autoImplicit false

/-! The fast selector stores a reduced signature in the pivot table but
retains the original labelled input. The original signatures themselves
are independent and span precisely the table space. -/
namespace Cryptopals.HighestPivotPairedSelector

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.BinaryInputPreparation
open Cryptopals.HighestPivotIndependence
open Cryptopals.HighestPivotReduction
open Cryptopals.HighestPivotInsertion
open Cryptopals.HighestPivotScan

def family {α : Type*} (width : Nat) (selected : List (α × Nat)) :
    Fin selected.length → Fin width → ZMod 2 :=
  fun index => unpackBits width (selected.get index).2

theorem family_span {α : Type*} (width : Nat) (selected : List (α × Nat)) :
    Submodule.span (ZMod 2) (Set.range (family width selected)) =
      inputSpace width (selected.map Prod.snd) := by
  congr 1
  ext vector
  simp only [Set.mem_range, family, List.map_map, Finset.mem_coe,
    List.mem_toFinset, List.mem_map, Function.comp_apply]
  constructor
  · rintro ⟨index, rfl⟩
    exact ⟨selected.get index, List.get_mem _ _, rfl⟩
  · rintro ⟨item, member, rfl⟩
    obtain ⟨index, rfl⟩ := List.mem_iff_get.1 member
    exact ⟨index, rfl⟩

theorem append_independent {α : Type*} (width : Nat) (selected : List (α × Nat)) (item : α × Nat)
    (independent : LinearIndependent (ZMod 2) (family width selected))
    (outside : unpackBits width item.2 ∉ inputSpace width (selected.map Prod.snd)) :
    LinearIndependent (ZMod 2) (family width (selected ++ [item])) := by
  have expanded := (linearIndependent_finSnoc (x := unpackBits width item.2)).2
    ⟨independent, by rwa [family_span]⟩
  have same : family width (selected ++ [item]) =
      fun index => (Fin.snoc (family width selected) (unpackBits width item.2) :
        Fin (selected.length + 1) → Fin width → ZMod 2)
        (Fin.cast (show (selected ++ [item]).length = selected.length + 1 by simp) index) := by
    funext index
    simp only [family, List.get_eq_getElem, Fin.snoc]
    split
    next before =>
      simp only [Fin.val_cast] at before
      simp only [Fin.val_cast, Fin.val_castLT, cast_eq, List.getElem_append_left before]
    next after =>
      simp only [Fin.val_cast] at after
      have atEnd : index.val = selected.length := by
        have := index.isLt
        simp only [List.length_append, List.length_singleton] at this
        omega
      simp only [cast_eq]
      rw [List.getElem_append_right (by omega : selected.length ≤ index.val)]
      simp only [atEnd, Nat.sub_self, List.getElem_cons_zero]
  rw [same]
  exact expanded.comp _ (Fin.cast_injective _)

structure State (α : Type*) (width : Nat) where
  table : Table width
  selected : List (α × Nat)

def Sound {α : Type*} {width : Nat} (state : State α width) : Prop :=
  Valid state.table ∧
    LinearIndependent (ZMod 2) (family width state.selected) ∧
    inputSpace width (state.selected.map Prod.snd) = space state.table

def initial (α : Type*) (width : Nat) : State α width := ⟨fun _ => 0, []⟩

theorem initial_sound (α : Type*) (width : Nat) : Sound (initial α width) := by
  refine ⟨empty_valid width, ?_, ?_⟩
  · change LinearIndependent (ZMod 2) (family width ([] : List (α × Nat)))
    apply Fintype.linearIndependent_iff.2
    intro coefficients vanishes index
    exact Fin.elim0 index
  · exact (input_space_nil width).trans (empty_space width).symm

def push {α : Type*} {width : Nat} (state : State α width) (item : α × Nat) : State α width :=
  if residue state.table (masked width item.2) = 0 then state
  else ⟨step state.table item.2, state.selected ++ [item]⟩

theorem input_space_append (width : Nat) (left right : List Nat) :
    inputSpace width (left ++ right) = inputSpace width left ⊔ inputSpace width right := by
  simp only [inputSpace, List.map_append, List.toFinset_append, Finset.coe_union,
    Submodule.span_union]

theorem push_sound {α : Type*} {width : Nat} (state : State α width) (sound : Sound state)
    (item : α × Nat) : Sound (push state item) := by
  unfold push
  split
  · exact sound
  next nonzero =>
    have outsideTable : unpackBits width item.2 ∉ space state.table := by
      intro member
      apply nonzero
      apply (residue_zero_iff_member state.table sound.1 _ (masked_bounded width item.2)).2
      rwa [unpack_masked]
    refine ⟨step_valid state.table sound.1 item.2,
      append_independent width state.selected item sound.2.1 (by rwa [sound.2.2]), ?_⟩
    change inputSpace width ((state.selected ++ [item]).map Prod.snd) = _
    rw [List.map_append, input_space_append, sound.2.2, step_space state.table sound.1]
    simp only [List.map_singleton, input_space_cons, input_space_nil, sup_bot_eq]

def select {α : Type*} {width : Nat} (limit : Nat) (state : State α width) :
    List (α × Nat) → State α width
  | [] => state
  | item :: rest =>
      if limit ≤ state.selected.length then state
      else select limit (push state item) rest

theorem select_sound {α : Type*} {width : Nat} (limit : Nat) (state : State α width)
    (sound : Sound state) (inputs : List (α × Nat)) : Sound (select limit state inputs) := by
  induction inputs generalizing state with
  | nil => exact sound
  | cons item rest ih =>
      simp only [select]
      split
      · exact sound
      · exact ih _ (push_sound state sound item)

theorem selected_originals_independent {α : Type*} (width limit : Nat) (inputs : List (α × Nat)) :
    LinearIndependent (ZMod 2)
      (family width (select limit (initial α width) inputs).selected) :=
  (select_sound limit _ (initial_sound α width) inputs).2.1

theorem selected_originals_span {α : Type*} (width limit : Nat) (inputs : List (α × Nat)) :
    inputSpace width ((select limit (initial α width) inputs).selected.map Prod.snd) =
      space (select limit (initial α width) inputs).table :=
  (select_sound limit _ (initial_sound α width) inputs).2.2

theorem step_of_zero {width : Nat} (table : Table width) (input : Nat)
    (zero : residue table (masked width input) = 0) : step table input = table := by
  simp only [step, zero, ne_eq, not_true_eq_false, false_and, dite_false]

theorem push_space {α : Type*} {width : Nat} (state : State α width) (valid : Valid state.table)
    (item : α × Nat) :
    space (push state item).table =
      space state.table ⊔ Submodule.span (ZMod 2) {unpackBits width item.2} := by
  unfold push
  split
  next zero =>
    have equality := step_space state.table valid item.2
    rw [step_of_zero state.table item.2 zero] at equality
    exact equality
  · exact step_space state.table valid item.2

theorem push_length {α : Type*} {width : Nat} (state : State α width) (item : α × Nat) :
    state.selected.length ≤ (push state item).selected.length ∧
      (push state item).selected.length ≤ state.selected.length + 1 := by
  by_cases zero : residue state.table (masked width item.2) = 0
  · rw [push, ite_eq_left zero]
    exact ⟨le_refl _, by omega⟩
  · rw [push, ite_eq_right zero]
    change state.selected.length ≤ (state.selected ++ [item]).length ∧
      (state.selected ++ [item]).length ≤ state.selected.length + 1
    simp only [List.length_append, List.length_singleton]
    omega

theorem select_length_le {α : Type*} {width : Nat} (limit : Nat) (state : State α width)
    (initialBound : state.selected.length ≤ limit) (inputs : List (α × Nat)) :
    (select limit state inputs).selected.length ≤ limit := by
  induction inputs generalizing state with
  | nil => exact initialBound
  | cons item rest ih =>
      simp only [select]
      split
      · exact initialBound
      next notFull =>
        exact ih _ (by have := push_length state item; omega)

theorem select_full_or_spans {α : Type*} {width : Nat} (limit : Nat) (state : State α width)
    (valid : Valid state.table) (inputs : List (α × Nat)) :
    limit ≤ (select limit state inputs).selected.length ∨
      space (select limit state inputs).table =
        space state.table ⊔ inputSpace width (inputs.map Prod.snd) := by
  induction inputs generalizing state with
  | nil => exact Or.inr (by rw [select, List.map_nil, input_space_nil, sup_bot_eq])
  | cons item rest ih =>
      simp only [select]
      split
      next full => exact Or.inl full
      next notFull =>
        have pushValid : Valid (push state item).table := by
          unfold push
          split
          · exact valid
          · exact step_valid state.table valid item.2
        rcases ih (push state item) pushValid with full | spans
        · exact Or.inl full
        · exact Or.inr (by rw [spans, push_space state valid, List.map_cons,
            input_space_cons, sup_assoc])

theorem selected_count_eq_limit {α : Type*} (width limit : Nat) (inputs : List (α × Nat))
    (ranked : limit ≤ Module.finrank (ZMod 2) (inputSpace width (inputs.map Prod.snd))) :
    (select limit (initial α width) inputs).selected.length = limit := by
  apply le_antisymm (select_length_le limit _ (by simp [initial]) inputs)
  rcases select_full_or_spans limit (initial α width) (empty_valid width) inputs with full | spans
  · exact full
  · have sound := select_sound limit (initial α width) (initial_sound α width) inputs
    have rank := finrank_span_eq_card sound.2.1
    rw [family_span, sound.2.2, spans] at rank
    have empty : space (initial α width).table = ⊥ := empty_space width
    rw [empty, bot_sup_eq] at rank
    simpa only [Fintype.card_fin, rank] using ranked

theorem selected_extension_sublist {α : Type*} {width : Nat} (limit : Nat) (state : State α width)
    (inputs : List (α × Nat)) :
    ∃ chosen, (select limit state inputs).selected = state.selected ++ chosen ∧ chosen.Sublist inputs := by
  induction inputs generalizing state with
  | nil => exact ⟨[], by simp [select], List.Sublist.refl []⟩
  | cons item rest ih =>
      simp only [select]
      split
      · exact ⟨[], by simp, List.nil_sublist _⟩
      · obtain ⟨chosen, equality, sublist⟩ := ih (push state item)
        by_cases zero : residue state.table (masked width item.2) = 0
        · simp only [push, zero, ite_true] at equality ⊢
          exact ⟨chosen, equality, sublist.cons item⟩
        · simp only [push, zero, ite_false] at equality ⊢
          exact ⟨item :: chosen, by simpa only [List.append_assoc, List.singleton_append] using equality,
            sublist.cons_cons item⟩

theorem selected_sublist {α : Type*} (width limit : Nat) (inputs : List (α × Nat)) :
    (select limit (initial α width) inputs).selected.Sublist inputs := by
  obtain ⟨chosen, equality, sublist⟩ := selected_extension_sublist limit (initial α width) inputs
  have same : (select limit (initial α width) inputs).selected = chosen := by
    simpa only [initial, List.nil_append] using equality
  rw [same]
  exact sublist

theorem selected_window {α : Type*} (width : Nat) (inputs : List (α × Nat))
    (ranked : 17 ≤ Module.finrank (ZMod 2) (inputSpace width (inputs.map Prod.snd))) :
    (select 17 (initial α width) inputs).selected.length = 17 ∧
      LinearIndependent (ZMod 2) (family width (select 17 (initial α width) inputs).selected) ∧
      (select 17 (initial α width) inputs).selected.Sublist inputs :=
  ⟨selected_count_eq_limit width 17 inputs ranked, selected_originals_independent width 17 inputs,
    selected_sublist width 17 inputs⟩

end Cryptopals.HighestPivotPairedSelector
