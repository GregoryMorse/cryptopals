import SchoofCompactPrimeBound
import SchoofClassicalSelectorPublic

set_option autoImplicit false
set_option Elab.async false

/-! The compact auxiliary-prime estimate supplies the cutoff premises of
the actual odd and leading-two selector completion and cost theorems. -/
namespace Cryptopals.SchoofCompactSelectorCompletion

open SchoofCompactPrimeBound (cutoff)

theorem prime_product_eq (limit field : Nat) :
    SchoofCompactPrimeBound.product limit field = SchoofPrimeProductFinite.product limit field :=
  rfl

theorem cutoff_below_sharp (scale : Nat) : cutoff scale < 16384 + 16 * scale.size := by
  unfold cutoff
  exact max_lt_iff.mpr ⟨by omega, by omega⟩

private theorem cutoff_large (scale : Nat) : 2 ≤ cutoff scale :=
  (by decide : 2 ≤ 1024).trans (Nat.le_max_left _ _)

theorem target_wide (scale field target : Nat) (valid : 3 ≤ field)
    (within : field ≤ scale) (targetBound : target ≤ 4 * scale) :
    2 * target < SchoofPrimeProductFinite.product (cutoff scale) field := by
  have wide := SchoofCompactPrimeBound.product_wide scale field valid within
  rw [prime_product_eq] at wide
  omega

theorem selector_fuel_fits (scale target : Nat) (targetBound : target ≤ 4 * scale) :
    SchoofOddSelectorProgram.fuel target ≤ cutoff scale := by
  have fuel := SchoofOddSelectorPublic.fuel_bits target
  have targetBits := (Nat.size_le_size targetBound).trans
    (SchoofTrialPrimeWork.product_bits 4 scale 3 scale.size (by decide) le_rfl)
  have pad : 6 * scale.size + 12 ≤ cutoff scale := Nat.le_max_right _ _
  omega

theorem odd_complete (csharp : Bool) (scale field target : Nat) (valid : 5 ≤ field)
    (within : field ≤ scale) (targetBound : target ≤ 4 * scale)
    (room : csharp = true → 4 * cutoff scale ≤ 2147483647) :
    ∃ values,
      SchoofOddSelectorMeaning.Meaning field target (cutoff scale) 2 1
        (SchoofOddSelectorProgram.fuel target) (SchoofOddSelectorProgram.compute csharp field target) values ∧
      (SchoofOddSelectorProgram.compute csharp field target).work ≤
        SchoofOddSelectorWork.budget csharp field target (cutoff scale) := by
  have large := cutoff_large scale
  have wide := target_wide scale field target (by omega) within targetBound
  have fuelRoom : csharp = true → SchoofOddSelectorProgram.fuel target ≤ 2147483647 := fun host => by
    have cutoffRoom := room host
    have fuelBound := selector_fuel_fits scale target targetBound
    omega
  obtain ⟨values, meaning⟩ := SchoofOddSelectorMeaning.compute_complete csharp field target
    (cutoff scale) valid large wide room fuelRoom
  exact ⟨values, meaning, SchoofOddSelectorWork.complete_cost csharp field target _ large wide room⟩

theorem classical_complete (csharp : Bool) (scale field target : Nat) (valid : 3 ≤ field)
    (within : field ≤ scale) (targetBound : target ≤ 4 * scale)
    (room : csharp = true → 2 * cutoff scale ≤ 2147483647) :
    ∃ values, SchoofClassicalSelectorPublic.Completed csharp field target (cutoff scale) values :=
  SchoofClassicalSelectorPublic.complete csharp field target (cutoff scale) valid
    (cutoff_large scale) (target_wide scale field target valid within targetBound) room

/-- Allocation formula with the compact level substituted into the verified
precision shape. This counts cells and checks signed 32-bit representability. -/
def allocation (field verification : Nat) : Nat :=
  4 * cutoff field * (cutoff field + verification + 2)

theorem allocation_at_512_iff (field : Nat) :
    allocation field 512 ≤ 2147483647 ↔ field.size ≤ 3817 := by
  constructor
  · intro fits
    by_contra tooWide
    have lower : 22920 ≤ cutoff field := by
      have bound : 6 * field.size + 12 ≤ cutoff field := Nat.le_max_right _ _
      omega
    have tooLarge : 2147483647 < 4 * 22920 * (22920 + 512 + 2) := by decide
    have compared : 4 * 22920 * (22920 + 512 + 2) ≤ allocation field 512 :=
      Nat.mul_le_mul (Nat.mul_le_mul_left 4 lower) (by omega)
    exact (Nat.not_lt_of_ge (compared.trans fits)) tooLarge
  · intro within
    have upper : cutoff field ≤ 22914 := by
      unfold cutoff
      exact max_le_iff.mpr ⟨by decide, by omega⟩
    have compared : allocation field 512 ≤ 4 * 22914 * (22914 + 512 + 2) :=
      Nat.mul_le_mul (Nat.mul_le_mul_left 4 upper) (by omega)
    exact compared.trans (by decide)

theorem allocation_supported (field verification : Nat) (bits : field.size ≤ 3817)
    (terms : verification ≤ 512) : allocation field verification ≤ 2147483647 := by
  have compared : allocation field verification ≤ allocation field 512 := by
    unfold allocation
    exact Nat.mul_le_mul_left _ (by omega)
  exact compared.trans ((allocation_at_512_iff field).mpr bits)

end Cryptopals.SchoofCompactSelectorCompletion
