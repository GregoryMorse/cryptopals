import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! The manual Python/C# baby tables start at a masked point hash and probe
successive slots. This finite cyclic model isolates the capacity argument;
the power-of-two bit-mask equivalence is proved here, while mutable-array
representation remains a separate obligation. -/
namespace Cryptopals.Fault66ProbeCapacity

variable (capacity : ℕ) [NeZero capacity]

def probe (start : ZMod capacity) (offset : ℕ) : ZMod capacity :=
  start + offset

/-- The host tables mask the initial hash and every successor slot. -/
def maskedProbe (bits start : ℕ) : ℕ → ℕ
  | 0 => start &&& (2 ^ bits - 1)
  | offset + 1 => (maskedProbe bits start offset + 1) &&& (2 ^ bits - 1)

theorem masked_probe_eq_mod (bits start offset : ℕ) :
    maskedProbe bits start offset = (start + offset) % 2 ^ bits := by
  induction offset with
  | zero =>
      simp [maskedProbe, Nat.and_two_pow_sub_one_eq_mod]
  | succ offset ih =>
      simp only [maskedProbe, Nat.and_two_pow_sub_one_eq_mod, ih]
      rw [Nat.mod_add_mod]
      simp only [Nat.add_assoc]

theorem masked_probe_eq_cyclic (bits start offset : ℕ) :
    (maskedProbe bits start offset : ZMod (2 ^ bits)) =
      probe (2 ^ bits) (start : ZMod (2 ^ bits)) offset := by
  simp [masked_probe_eq_mod, probe]

theorem probe_covers (start target : ZMod capacity) :
    ∃ offset : Fin capacity, probe capacity start offset.val = target := by
  refine ⟨⟨(target - start).val, ZMod.val_lt _⟩, ?_⟩
  simp only [probe, ZMod.natCast_zmod_val]
  abel

theorem masked_probe_covers (bits start target : ℕ)
    (targetWithin : target < 2 ^ bits) :
    ∃ offset : Fin (2 ^ bits),
      maskedProbe bits start offset.val = target := by
  obtain ⟨offset, atTarget⟩ := probe_covers (2 ^ bits)
    (start : ZMod (2 ^ bits)) (target : ZMod (2 ^ bits))
  refine ⟨offset, ?_⟩
  have castEqual :
      (maskedProbe bits start offset.val : ZMod (2 ^ bits)) =
        (target : ZMod (2 ^ bits)) := by
    simpa only [masked_probe_eq_cyclic] using atTarget
  have probeWithin : maskedProbe bits start offset.val < 2 ^ bits := by
    rw [masked_probe_eq_mod]
    exact Nat.mod_lt _ (pow_pos (by norm_num) _)
  have valueEqual := congrArg ZMod.val castEqual
  simpa [ZMod.val_natCast, Nat.mod_eq_of_lt probeWithin,
    Nat.mod_eq_of_lt targetWithin] using valueEqual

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

theorem masked_half_full_finds_empty (bits start width : ℕ)
    (occupied : Finset (ZMod (2 ^ bits)))
    (capacityBound : 2 * width ≤ 2 ^ bits)
    (inserted : occupied.card ≤ width) (positive : 0 < width) :
    ∃ offset : Fin (2 ^ bits),
      (maskedProbe bits start offset.val : ZMod (2 ^ bits)) ∉ occupied := by
  obtain ⟨offset, empty⟩ := half_full_finds_empty
    (2 ^ bits) (start : ZMod (2 ^ bits)) occupied width
    capacityBound inserted positive
  exact ⟨offset, by simpa only [masked_probe_eq_cyclic] using empty⟩

end Cryptopals.Fault66ProbeCapacity
