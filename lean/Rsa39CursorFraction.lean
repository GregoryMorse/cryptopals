import Rsa39CursorTable
import Rsa39GeneralSampler

/-!
Relate the source-cursor all-rejected raw table to the general upper-half
sampler's finite count. The two finite raw types have equal cardinality for
each source byte width and mask range.
-/

namespace Cryptopals.Rsa39CursorFraction

open Cryptopals.Rsa39CursorTable
open Cryptopals.Rsa39GeneralSampler
open Cryptopals.Rsa39ByteFoldEquiv
open MeasureTheory ProbabilityTheory

def rawTableCast (width H M : Nat)
    (hRaw : 256^width = H * (2 * M)) :
    (Fin 256 → Fin (256^width)) ≃
      (Fin 256 → Fin (H * (2 * M))) := by
  let e : Fin (256^width) ≃ Fin (H * (2 * M)) := {
    toFun := Fin.cast hRaw
    invFun := Fin.cast hRaw.symm
    left_inv := by intro value; apply Fin.ext; rfl
    right_inv := by intro value; apply Fin.ext; rfl }
  exact Equiv.piCongrRight (fun _ => e)

theorem rawTableCast_apply (width H M : Nat)
    (hRaw : 256^width = H * (2 * M))
    (table : Fin 256 → Fin (256^width)) (attempt : Fin 256) :
    (rawTableCast width H M hRaw table attempt).val =
      (table attempt).val := by
  rfl

theorem rawRejectionTable_cast_iff (bound width H M : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (table : Fin 256 → Fin (256^width)) :
    table ∈ rawRejectionTable bound width ↔
      rawTableCast width H M hRaw table ∈
        rawUpperRejectedTable H M bound := by
  simp only [rawRejectionTable, rawUpperRejectedTable,
    rawUpperRejectedWords, Finset.mem_filter, Finset.mem_univ,
    true_and, Fintype.mem_piFinset]
  simp only [rawTableCast_apply, hMask]

theorem rawRejectionTable_card (bound width H M : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hM : 0 < M) (hBound : bound ≤ 2 * M) :
    (rawRejectionTable bound width).card =
      (H * (2 * M - bound))^256 := by
  have hImage :
      (rawRejectionTable bound width).image
        (rawTableCast width H M hRaw) =
          rawUpperRejectedTable H M bound := by
    ext target
    simp only [Finset.mem_image]
    constructor
    · rintro ⟨source, hSource, rfl⟩
      exact (rawRejectionTable_cast_iff bound width H M
        hRaw hMask source).mp hSource
    · intro hTarget
      refine ⟨(rawTableCast width H M hRaw).symm target, ?_, ?_⟩
      · exact (rawRejectionTable_cast_iff bound width H M
          hRaw hMask _).mpr (by simpa using hTarget)
      · simp
  have hCard : (rawRejectionTable bound width).card =
      (rawUpperRejectedTable H M bound).card := by
    rw [← hImage]
    exact (Finset.card_image_iff.mpr
      (rawTableCast width H M hRaw).injective.injOn).symm
  rw [hCard, rawUpperRejectedTable_card H M bound hM hBound]

theorem rawRejectionTable_fraction (bound width H M : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hM : 0 < M) (hLower : M ≤ bound)
    (hUpper : bound ≤ 2 * M) :
    2^256 * (rawRejectionTable bound width).card ≤
      Fintype.card (Fin 256 → Fin (256^width)) := by
  rw [rawRejectionTable_card bound width H M
    hRaw hMask hM hUpper,
    Fintype.card_pi_const, Fintype.card_fin, hRaw]
  simpa [rawUpperRejectedTable_card H M bound hM hUpper,
    Fintype.card_pi_const] using
      (upper_bound_256_exhaustion_fraction
        H M bound hM hLower hUpper)

theorem uniform_raw_rejection_probability (bound width H M : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hH : 0 < H) (hM : 0 < M)
    (hLower : M ≤ bound) (hUpper : bound ≤ 2 * M)
    [MeasurableSpace (Fin 256 → Fin (256^width))]
    [MeasurableSingletonClass (Fin 256 → Fin (256^width))]
    [MeasurableSpace (Fin 256 → Fin (H * (2 * M)))]
    [MeasurableSingletonClass (Fin 256 → Fin (H * (2 * M)))] :
    (uniformOn (Set.univ : Set (Fin 256 → Fin (256^width)))).real
      (rawRejectionTable bound width : Set _) ≤ (1 : ℝ) / 2^256 := by
  have hEvent :
      {table : Fin 256 → Fin (256^width) |
        rawTableCast width H M hRaw table ∈
          rawUpperRejectedTable H M bound} =
        (rawRejectionTable bound width : Set _) := by
    ext table
    exact (rawRejectionTable_cast_iff bound width H M
      hRaw hMask table).symm
  rw [← hEvent, measureReal_def,
    uniform_equiv_event (rawTableCast width H M hRaw)
      (rawUpperRejectedTable H M bound)]
  exact uniform_upper_bound_exhaustion_probability
    H M bound hH hM hLower hUpper

end Cryptopals.Rsa39CursorFraction
