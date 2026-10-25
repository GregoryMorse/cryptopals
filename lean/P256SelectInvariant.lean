import P256SelectProgram

set_option autoImplicit false

/-! The unique selected row in a prefix of the actual sixteen-row scan. -/
namespace Cryptopals.P256SelectInvariant

open P256CarryLimb P256SimdLane P256SelectMachine

def block (table : Nat → Nat) (row half : Nat) : Nat := pair table (12 * row + 2 * half)

def selectedPrefix (table : Nat → Nat) (index cursor half : Nat) : Nat :=
  if 1 ≤ index ∧ index ≤ cursor then block table (index - 1) half else 0

structure Invariant (table : Nat → Nat) (index cursor : Nat) (state : State) : Prop where
  accumulators : ∀ half, half < 6 → state.vectors half = selectedPrefix table (index % laneRadix) cursor half
  counter : state.vectors 13 = shuffle0 (cursor + 1)
  wanted : state.vectors 14 = shuffle0 (index % laneRadix)
  one : state.vectors 15 = shuffle0 1
  ax : state.ax = 16 - cursor
  di : state.di = 96 * cursor

theorem prefix_zero (table : Nat → Nat) (index half : Nat) : selectedPrefix table index 0 half = 0 := by
  simp only [selectedPrefix, show ¬ (1 ≤ index ∧ index ≤ 0) by omega, ↓reduceIte]

theorem prefix_step (table : Nat → Nat) (index cursor half : Nat) :
    Nat.xor (selectedPrefix table index cursor half) (if cursor + 1 = index then block table cursor half else 0) =
      selectedPrefix table index (cursor + 1) half := by
  by_cases same : cursor + 1 = index
  · subst index
    simp [selectedPrefix]
  · by_cases before : 1 ≤ index ∧ index ≤ cursor
    · have after : 1 ≤ index ∧ index ≤ cursor + 1 := by omega
      simp [selectedPrefix, same, before, after]
    · have after : ¬ (1 ≤ index ∧ index ≤ cursor + 1) := by omega
      simp [selectedPrefix, same, before, after]

theorem prefix_bound (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (index cursor half : Nat) :
    selectedPrefix table index cursor half < vectorRadix := by
  unfold selectedPrefix
  split_ifs
  · exact pair_bound table tableBound _
  · decide

theorem address_exact (cursor half : Nat) : (96 * cursor + 16 * half) / 8 = 12 * cursor + 2 * half := by omega

theorem address_bound (cursor half : Nat) (cursorBound : cursor < 16) (halfBound : half < 6) :
    96 * cursor + 16 * half + 16 ≤ 1536 ∧ 12 * cursor + 2 * half + 1 < 192 := by omega

theorem complete_prefix (table : Nat → Nat) (index half : Nat) :
    selectedPrefix table index 16 half = if 1 ≤ index ∧ index ≤ 16 then block table (index - 1) half else 0 := rfl

end Cryptopals.P256SelectInvariant
