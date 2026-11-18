import Mathlib.SetTheory.Cardinal.Finite

set_option autoImplicit false

/-! Exact counting for a window whose starting position is determined by the
words before it. The finite sample space contains every word of the given
length, including positions after the window. -/
namespace Cryptopals.FiniteStoppedWindow

abbrev Words (α : Type*) (length : Nat) := Fin length → α

variable {α : Type*} {total width : Nat}

def window (words : Words α total) (start : Nat) (fits : start + width ≤ total) :
    Words α width :=
  fun i => words ⟨start + i.val, by omega⟩

def overwrite (words : Words α total) (start : Nat) (replacement : Words α width) :
    Words α total :=
  fun i => if inside : start ≤ i.val ∧ i.val < start + width then
    replacement ⟨i.val - start, by omega⟩
  else words i

theorem overwrite_before (words : Words α total) (start : Nat) (replacement : Words α width)
    (i : Fin total) (before : i.val < start) : overwrite words start replacement i = words i := by
  rw [overwrite, dite_eq_right (by omega)]

theorem window_overwrite (words : Words α total) (start : Nat) (replacement : Words α width)
    (fits : start + width ≤ total) : window (overwrite words start replacement) start fits = replacement := by
  funext i
  have bound := i.isLt
  simp only [window, overwrite]
  rw [dite_eq_left (by exact ⟨by omega, by omega⟩)]
  apply congrArg replacement
  exact Fin.ext (by simp)

theorem overwrite_overwrite (words : Words α total) (start : Nat)
    (first second : Words α width) :
    overwrite (overwrite words start first) start second = overwrite words start second := by
  funext i
  by_cases inside : start ≤ i.val ∧ i.val < start + width <;> simp [overwrite, inside]

theorem overwrite_window (words : Words α total) (start : Nat) (fits : start + width ≤ total) :
    overwrite words start (window words start fits) = words := by
  funext i
  by_cases inside : start ≤ i.val ∧ i.val < start + width
  · simp only [overwrite, inside, window]
    apply congrArg words
    apply Fin.ext
    change start + (i.val - start) = i.val
    omega
  · simp [overwrite, inside]

structure PrefixRule (α : Type*) (total width : Nat) where
  start : Words α total → Nat
  fits : ∀ words, start words + width ≤ total
  history : Words α total → Prop
  determined : ∀ before after,
    (∀ i : Fin total, i.val < start before → after i = before i) →
      start after = start before ∧ (history after ↔ history before)

def observed (rule : PrefixRule α total width) (words : Words α total) : Words α width :=
  window words (rule.start words) (rule.fits words)

private theorem overwrite_stable (rule : PrefixRule α total width) (words : Words α total)
    (replacement : Words α width) :
    rule.start (overwrite words (rule.start words) replacement) = rule.start words ∧
      (rule.history (overwrite words (rule.start words) replacement) ↔ rule.history words) :=
  rule.determined _ _ fun i before => overwrite_before _ _ _ i before

private theorem window_congr_start (words : Words α total) {left right : Nat}
    (same : left = right) (fitsLeft : left + width ≤ total) (fitsRight : right + width ≤ total) :
    window words left fitsLeft = window words right fitsRight := by
  subst right
  rfl

theorem observed_overwrite (rule : PrefixRule α total width) (words : Words α total)
    (replacement : Words α width) :
    observed rule (overwrite words (rule.start words) replacement) = replacement := by
  unfold observed
  exact (window_congr_start _ (overwrite_stable rule words replacement).1 _ (rule.fits words)).trans
    (window_overwrite words (rule.start words) replacement (rule.fits words))

theorem overwrite_restore (rule : PrefixRule α total width) (words : Words α total)
    (replacement : Words α width) :
    overwrite (overwrite words (rule.start words) replacement)
      (rule.start (overwrite words (rule.start words) replacement)) (observed rule words) = words := by
  rw [(overwrite_stable rule words replacement).1, overwrite_overwrite]
  exact overwrite_window words (rule.start words) (rule.fits words)

def windowSwap (rule : PrefixRule α total width) (event : Words α width → Prop) :
    ({words : Words α total // rule.history words ∧ event (observed rule words)} × Words α width) ≃
    ({words : Words α total // rule.history words} × {block : Words α width // event block}) where
  toFun pair :=
    (⟨overwrite pair.1.val (rule.start pair.1.val) pair.2,
        (overwrite_stable rule pair.1.val pair.2).2.mpr pair.1.property.1⟩,
      ⟨observed rule pair.1.val, pair.1.property.2⟩)
  invFun pair :=
    (⟨overwrite pair.1.val (rule.start pair.1.val) pair.2.val,
        (overwrite_stable rule pair.1.val pair.2.val).2.mpr pair.1.property,
        (observed_overwrite rule pair.1.val pair.2.val).symm ▸ pair.2.property⟩,
      observed rule pair.1.val)
  left_inv pair := Prod.ext (Subtype.ext (overwrite_restore rule pair.1.val pair.2))
    (observed_overwrite rule pair.1.val pair.2)
  right_inv pair := Prod.ext (Subtype.ext (overwrite_restore rule pair.1.val pair.2.val))
    (Subtype.ext (observed_overwrite rule pair.1.val pair.2.val))

theorem stopped_window_count (rule : PrefixRule α total width) (event : Words α width → Prop) :
    Nat.card {words : Words α total // rule.history words ∧ event (observed rule words)} *
        Nat.card α ^ width =
      Nat.card {words : Words α total // rule.history words} *
        Nat.card {block : Words α width // event block} := by
  simpa only [Nat.card_prod, Nat.card_fun, Nat.card_fin] using Nat.card_congr (windowSwap rule event)

end Cryptopals.FiniteStoppedWindow
