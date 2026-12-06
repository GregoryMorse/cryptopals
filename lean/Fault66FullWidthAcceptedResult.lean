import Fault66IndexedScan
import Solution8_66

set_option autoImplicit false
set_option Elab.async false

/-! Generic 123-stage output join for an encoded 125-bit scalar. A
monotone, accepted witness schedule is explicit; the separate probabilistic
gate must still establish such a schedule for the efficient source. -/
namespace Cryptopals.Fault66FullWidthAcceptedResult

open Cryptopals.FaultOracle

theorem full_123_stage_result_at_limit {G : Type} [AddCommGroup G]
    [DecidableEq G]
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (witness : Nat → Nat) (limit : Nat) (base publicPoint : G)
    (secret : Nat) (lastBit : Bool)
    (increasing : ∀ index < 123, witness index + 1 ≤ witness (index + 1))
    (bounded : ∀ index < 123, witness index ≤ limit)
    (valid : ∀ index < 123, ∀ x bit,
      indexedProbe point (target index) observe x = some bit →
        bit = actual index)
    (accepted : ∀ index < 123,
      indexedProbe point (target index) observe (witness index) =
        some (actual index))
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1 (expectedBits actual 123 0) +
      (if lastBit then 1 else 0)) :
    ∃ finalCursor,
      indexedRecover point target observe limit 123 0 0 =
        some (expectedBits actual 123 0, finalCursor) ∧
      finalCursor ≤ limit + 1 ∧
      finalBitFromPublic base
        (coefficient 1 (expectedBits actual 123 0)) publicPoint =
          some lastBit := by
  obtain ⟨finalCursor, run, _⟩ :=
    indexed_recover_from_schedule point target observe actual witness
      limit 123 0 0
      (by intro index low high; exact increasing index (by omega))
      (by intro index low high; exact bounded index (by omega))
      (by intro index low high x bit; exact valid index (by omega) x bit)
      (by intro index low high; exact accepted index (by omega))
      (Nat.zero_le _)
  have cursorBound := (indexed_recover_cursor_bounds point target observe
    limit 123 0 0 (expectedBits actual 123 0) finalCursor
    (by omega) run).2.1
  have finalBit := finalBitFromPublic_correct base
    (coefficient 1 (expectedBits actual 123 0)) lastBit nonzero
  rw [← encoded, ← given] at finalBit
  refine ⟨finalCursor, run, ?_, finalBit⟩
  omega

theorem full_123_stage_result {G : Type} [AddCommGroup G]
    [DecidableEq G]
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (witness : Nat → Nat) (base publicPoint : G)
    (secret : Nat) (lastBit : Bool)
    (increasing : ∀ index < 123, witness index + 1 ≤ witness (index + 1))
    (bounded : ∀ index < 123, witness index ≤ 2 ^ 23 - 1)
    (valid : ∀ index < 123, ∀ x bit,
      indexedProbe point (target index) observe x = some bit →
        bit = actual index)
    (accepted : ∀ index < 123,
      indexedProbe point (target index) observe (witness index) =
        some (actual index))
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1 (expectedBits actual 123 0) +
      (if lastBit then 1 else 0)) :
    ∃ finalCursor,
      indexedRecover point target observe (2 ^ 23 - 1) 123 0 0 =
        some (expectedBits actual 123 0, finalCursor) ∧
      finalCursor ≤ 2 ^ 23 ∧
      finalBitFromPublic base
        (coefficient 1 (expectedBits actual 123 0)) publicPoint =
          some lastBit := by
  obtain ⟨cursor, run, bound, bit⟩ :=
    full_123_stage_result_at_limit point target observe actual witness
      (2 ^ 23 - 1) base publicPoint secret lastBit increasing bounded
      valid accepted nonzero given encoded
  refine ⟨cursor, run, ?_, bit⟩
  omega

theorem rebudgeted_123_stage_result {G : Type} [AddCommGroup G]
    [DecidableEq G]
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (witness : Nat → Nat) (base publicPoint : G)
    (secret : Nat) (lastBit : Bool)
    (increasing : ∀ index < 123, witness index + 1 ≤ witness (index + 1))
    (bounded : ∀ index < 123, witness index ≤ 2 ^ 26 - 1)
    (valid : ∀ index < 123, ∀ x bit,
      indexedProbe point (target index) observe x = some bit →
        bit = actual index)
    (accepted : ∀ index < 123,
      indexedProbe point (target index) observe (witness index) =
        some (actual index))
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1 (expectedBits actual 123 0) +
      (if lastBit then 1 else 0)) :
    ∃ finalCursor,
      indexedRecover point target observe (2 ^ 26 - 1) 123 0 0 =
        some (expectedBits actual 123 0, finalCursor) ∧
      finalCursor ≤ 2 ^ 26 ∧
      finalBitFromPublic base
        (coefficient 1 (expectedBits actual 123 0)) publicPoint =
          some lastBit := by
  obtain ⟨cursor, run, bound, bit⟩ :=
    full_123_stage_result_at_limit point target observe actual witness
      (2 ^ 26 - 1) base publicPoint secret lastBit increasing bounded
      valid accepted nonzero given encoded
  refine ⟨cursor, run, ?_, bit⟩
  omega

end Cryptopals.Fault66FullWidthAcceptedResult
