import FiniteStoppedWindow
import Mathlib.Logic.Equiv.Fin.Basic

set_option autoImplicit false
set_option Elab.async false

/-! A bounded first computation consumes a prefix of one uniform stream.
The next fixed-width window begins at the consumed count. -/
namespace Cryptopals.FinitePrefixPair

open FiniteStoppedWindow
variable {α β : Type*} {first later : Nat}

def splitWords (α : Type*) (first later : Nat) :
    Words α (first + later) ≃ Words α first × Words α later where
  toFun words := (fun i => words (i.castAdd later), fun i => words (i.natAdd first))
  invFun parts := Fin.addCases parts.1 parts.2
  left_inv words := by
    funext i
    refine Fin.addCases (motive := fun j =>
      Fin.addCases (fun k => words (k.castAdd later)) (fun k => words (k.natAdd first)) j =
        words j) ?_ ?_ i
    · intro k
      simp only [Fin.addCases_left]
    · intro k
      simp only [Fin.addCases_right]
  right_inv parts := Prod.ext
    (funext fun i => by simp only [Fin.addCases_left])
    (funext fun i => by simp only [Fin.addCases_right])

def firstResult (read : Words α first → β × Nat) (words : Words α (first + later)) : β × Nat :=
  read ((splitWords α first later words).1)

def nextWords (read : Words α first → β × Nat) (within : ∀ words, (read words).2 ≤ first)
    (words : Words α (first + later)) : Words α later :=
  window words (firstResult read words).2
    (Nat.add_le_add_right (within ((splitWords α first later words).1)) later)

def afterPrefix (read : Words α first → β × Nat) (within : ∀ words, (read words).2 ≤ first)
    (stable : ∀ before after, (∀ i : Fin first, i.val < (read before).2 → after i = before i) →
      read after = read before) (history : β × Nat → Prop) : PrefixRule α (first + later) later where
  start words := (firstResult read words).2
  fits words := Nat.add_le_add_right (within ((splitWords α first later words).1)) later
  history words := history (firstResult read words)
  determined before after agrees := by
    have same : firstResult read after = firstResult read before :=
      stable _ _ fun i earlier => agrees (i.castAdd later) earlier
    rw [same]
    exact ⟨rfl, Iff.rfl⟩

theorem first_result_count (read : Words α first → β × Nat) (history : β × Nat → Prop) :
    Nat.card { words : Words α (first + later) // history (firstResult read words) } =
      Nat.card { words : Words α first // history (read words) } * Nat.card (Words α later) := by
  let split := splitWords α first later
  let lift : { words : Words α (first + later) // history (firstResult read words) } ≃
      { words : Words α first // history (read words) } × Words α later :=
    { toFun := fun words => (⟨(split words.val).1, words.property⟩, (split words.val).2)
      invFun := fun pair => ⟨split.symm (pair.1.val, pair.2), by
        change history (read (split (split.symm (pair.1.val, pair.2))).1)
        rw [split.apply_symm_apply]
        exact pair.1.property⟩
      left_inv := fun words => Subtype.ext (split.symm_apply_apply words.val)
      right_inv := fun pair => by
        have roundTrip := split.apply_symm_apply (pair.1.val, pair.2)
        apply Prod.ext
        · apply Subtype.ext
          exact congrArg (fun parts : Words α first × Words α later => parts.1) roundTrip
        · exact congrArg (fun parts : Words α first × Words α later => parts.2) roundTrip }
  exact (Nat.card_congr lift).trans (Nat.card_prod _ _)

theorem joint_result_count [Finite α] [Nonempty α]
    (read : Words α first → β × Nat) (within : ∀ words, (read words).2 ≤ first)
    (stable : ∀ before after, (∀ i : Fin first, i.val < (read before).2 → after i = before i) →
      read after = read before) (history : β × Nat → Prop) (event : Words α later → Prop) :
    Nat.card { words : Words α (first + later) //
        history (firstResult read words) ∧ event (nextWords read within words) } =
      Nat.card { words : Words α first // history (read words) } *
        Nat.card { words : Words α later // event words } := by
  have counted := stopped_window_count (afterPrefix read within stable history) event
  change Nat.card { words : Words α (first + later) //
        history (firstResult read words) ∧ event (nextWords read within words) } * Nat.card α ^ later =
      Nat.card { words : Words α (first + later) // history (firstResult read words) } *
        Nat.card { words : Words α later // event words } at counted
  have widthCard : Nat.card (Words α later) = Nat.card α ^ later := by
    rw [Nat.card_fun, Nat.card_fin]
  rw [← widthCard, first_result_count] at counted
  have positive : 0 < Nat.card (Words α later) := Nat.card_pos
  apply Nat.eq_of_mul_eq_mul_right positive
  exact counted.trans (by ac_rfl)

private theorem either_card {Ω : Type*} [Finite Ω] (left right : Ω → Prop) :
    Nat.card {words : Ω // left words ∨ right words} =
      Nat.card {words : Ω // left words} + Nat.card {words : Ω // ¬left words ∧ right words} := by
  classical
  let partition : {words : Ω // left words ∨ right words} ≃
      {words : Ω // left words} ⊕ {words : Ω // ¬left words ∧ right words} :=
    { toFun := fun words =>
        if valid : left words.val then Sum.inl ⟨words.val, valid⟩
        else Sum.inr ⟨words.val, valid, words.property.resolve_left valid⟩
      invFun := fun side => side.elim (fun words => ⟨words.val, Or.inl words.property⟩)
        (fun words => ⟨words.val, Or.inr words.property.2⟩)
      left_inv := by
        intro words
        by_cases valid : left words.val <;> simp [valid]
      right_inv := by
        intro side
        cases side with
        | inl words =>
            simp [words.property]
        | inr words =>
            simp [words.property.1] }
  exact (Nat.card_congr partition).trans Nat.card_sum

theorem union_result_count [Finite α] [Nonempty α]
    (read : Words α first → β × Nat) (within : ∀ words, (read words).2 ≤ first)
    (stable : ∀ before after, (∀ i : Fin first, i.val < (read before).2 → after i = before i) →
      read after = read before) (left : β × Nat → Prop) (right : Words α later → Prop) :
    Nat.card { words : Words α (first + later) //
        left (firstResult read words) ∨ right (nextWords read within words) } =
      Nat.card { words : Words α first // left (read words) } * Nat.card (Words α later) +
        Nat.card { words : Words α first // ¬left (read words) } *
          Nat.card { words : Words α later // right words } := by
  rw [either_card, first_result_count read left,
    joint_result_count read within stable (fun result => ¬left result) right]

theorem union_bound_from_halves [Finite α] [Nonempty α]
    (read : Words α first → β × Nat) (within : ∀ words, (read words).2 ≤ first)
    (stable : ∀ before after, (∀ i : Fin first, i.val < (read before).2 → after i = before i) →
      read after = read before) (left : β × Nat → Prop) (right : Words α later → Prop) (bits : Nat)
    (leftBound : Nat.card { words : Words α first // left (read words) } * 2 ^ (bits + 1) ≤
      Nat.card (Words α first))
    (rightBound : Nat.card { words : Words α later // right words } * 2 ^ (bits + 1) ≤
      Nat.card (Words α later)) :
    Nat.card { words : Words α (first + later) //
        left (firstResult read words) ∨ right (nextWords read within words) } * 2 ^ bits ≤
      Nat.card (Words α (first + later)) := by
  have population : Nat.card (Words α (first + later)) =
      Nat.card (Words α first) * Nat.card (Words α later) :=
    (Nat.card_congr (splitWords α first later)).trans (Nat.card_prod _ _)
  rw [union_result_count read within stable left right, population]
  have retained : Nat.card { words : Words α first // ¬left (read words) } ≤ Nat.card (Words α first) :=
    Nat.card_le_card_of_injective Subtype.val Subtype.val_injective
  refine Nat.le_of_mul_le_mul_left ?_ (by decide : 0 < 2)
  calc
    _ = (Nat.card { words : Words α first // left (read words) } * 2 ^ (bits + 1)) *
          Nat.card (Words α later) +
        Nat.card { words : Words α first // ¬left (read words) } *
          (Nat.card { words : Words α later // right words } * 2 ^ (bits + 1)) := by
      simp only [pow_succ, Nat.add_mul, Nat.mul_add]
      ac_rfl
    _ ≤ _ := Nat.add_le_add (Nat.mul_le_mul_right _ leftBound) (Nat.mul_le_mul retained rightBound)
    _ = _ := (Nat.two_mul _).symm

end Cryptopals.FinitePrefixPair
