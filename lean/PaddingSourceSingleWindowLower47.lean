import PaddingSeekGap48
import PaddingSourceSingle

set_option autoImplicit false
set_option Elab.async false

/-! A source-level lower bound for the single-interval window search. -/
namespace Cryptopals.PaddingSourceSingleWindowLower47

open PaddingIntervals PaddingSourceScan PaddingSourceSeek PaddingSourceSingle PaddingSeekGap48

theorem one_query_windows_ge_seek (oracle : Int → Bool)
    (interval : Interval) (modulus b first : Int) :
    (seek interval modulus b first (3 * b).toNat).windows ≤
      (search oracle interval modulus b first 1).windows := by
  simp only [search]
  cases located : seek interval modulus b first (3 * b).toNat with
  | mk answer skipped windows =>
      cases answer with
      | none => exact Nat.le_refl _
      | some quotient =>
          cases scanned : scan oracle
              (window interval modulus b quotient).first
              (window interval modulus b quotient).last (0 + 1) with
          | mk answer calls =>
              simp only [scanned]
              cases answer with
              | some hit => exact Nat.le_refl _
              | none => split_ifs <;> simp

theorem byte_source_search_windows_unbounded (bound : Nat) (oracle : Int → Bool) :
    let b : Int := ((256 : Nat) ^ (bound + 2) : Int)
    let lower := 3 * b - 2
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    bound ≤ (search oracle (lower, upper) modulus b 2 1).windows ∧
      256 * b ≤ modulus ∧ modulus < 65536 * b := by
  have seekBound := byte_source_seek_windows_unbounded bound
  exact ⟨seekBound.1.trans (one_query_windows_ge_seek oracle _ _ _ _), seekBound.2⟩

end Cryptopals.PaddingSourceSingleWindowLower47
