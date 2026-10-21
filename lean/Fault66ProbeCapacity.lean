import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! The manual Python/C# baby tables start at a masked point hash and probe
successive slots. This finite cyclic model isolates the capacity argument;
the bit-mask and mutable-array refinements are separate obligations. -/
namespace Cryptopals.Fault66ProbeCapacity

variable (capacity : ℕ) [NeZero capacity]

def probe (start : ZMod capacity) (offset : ℕ) : ZMod capacity :=
  start + offset

theorem probe_covers (start target : ZMod capacity) :
    ∃ offset : Fin capacity, probe capacity start offset.val = target := by
  refine ⟨⟨(target - start).val, ZMod.val_lt _⟩, ?_⟩
  simp only [probe, ZMod.natCast_zmod_val]
  abel

omit [NeZero capacity] in
theorem probe_distinct (start : ZMod capacity) (left right : Fin capacity)
    (equal : probe capacity start left.val = probe capacity start right.val) :
    left = right := by
  have castEqual : (left.val : ZMod capacity) = (right.val : ZMod capacity) :=
    add_left_cancel equal
  have valueEqual := congrArg ZMod.val castEqual
  have natEqual : left.val = right.val := by
    simpa [ZMod.val_natCast, Nat.mod_eq_of_lt left.isLt,
      Nat.mod_eq_of_lt right.isLt] using valueEqual
  exact Fin.ext natEqual

theorem probe_finds_empty (start : ZMod capacity)
    (occupied : Finset (ZMod capacity))
    (room : occupied.card < capacity) :
    ∃ offset : Fin capacity, probe capacity start offset.val ∉ occupied := by
  by_contra noneEmpty
  push Not at noneEmpty
  have allOccupied : ∀ slot : ZMod capacity, slot ∈ occupied := by
    intro slot
    obtain ⟨offset, atSlot⟩ := probe_covers capacity start slot
    rw [← atSlot]
    exact noneEmpty offset
  have full : occupied = Finset.univ :=
    Finset.eq_univ_iff_forall.mpr allOccupied
  have cardEqual := congrArg Finset.card full
  simp only [Finset.card_univ, ZMod.card] at cardEqual
  omega

theorem half_full_finds_empty (start : ZMod capacity)
    (occupied : Finset (ZMod capacity)) (width : ℕ)
    (capacityBound : 2 * width ≤ capacity)
    (inserted : occupied.card ≤ width) (positive : 0 < width) :
    ∃ offset : Fin capacity, probe capacity start offset.val ∉ occupied := by
  apply probe_finds_empty capacity start occupied
  omega

end Cryptopals.Fault66ProbeCapacity
