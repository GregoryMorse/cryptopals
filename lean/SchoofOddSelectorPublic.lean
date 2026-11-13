import SchoofOddSelectorWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input public selector contracts. Both fixed curve targets
use a cutoff linear in field bits; arbitrary leaf targets use an original
field/target scale. Source fuel representability is derived, not assumed. -/
namespace Cryptopals.SchoofOddSelectorPublic

open SchoofOddSelectorProgram SchoofOddSelectorMeaning

def genericCutoff (field target : Nat) : Nat := SchoofPrimeProductBound.bound (max field (target+1))
def curveCutoff (field : Nat) : Nat := SchoofPrimeProductBound.bound field
def genericBudget (csharp : Bool) (field target : Nat) : Nat := SchoofOddSelectorWork.budget csharp field target (genericCutoff field target)
def curveBudget (csharp : Bool) (field target : Nat) : Nat := SchoofOddSelectorWork.budget csharp field target (curveCutoff field)

theorem fuel_bits (target : Nat) : fuel target ≤ target.size+2 := by
  have bits := SchoofTrialPrimeWork.product_bits 2 target 2 target.size (by decide) (Nat.le_refl _)
  unfold fuel
  omega

theorem generic_fuel_fits (field target : Nat) (room : 4*genericCutoff field target ≤ 2147483647) : fuel target ≤ 2147483647 := by
  have bits := fuel_bits target
  have targetBound := Nat.le_max_right field (target+1)
  have width := Nat.size_le_size (show target ≤ max field (target+1) by omega)
  unfold genericCutoff SchoofPrimeProductBound.bound at room
  omega

theorem curve_fuel_fits (field target : Nat) (within : target ≤ 4*field)
    (room : 4*curveCutoff field ≤ 2147483647) : fuel target ≤ 2147483647 := by
  have bits := fuel_bits target
  have targetBits := Nat.size_le_size within
  have fieldBits := SchoofTrialPrimeWork.product_bits 4 field 3 field.size (by decide) (Nat.le_refl _)
  unfold curveCutoff SchoofPrimeProductBound.bound at room
  omega

theorem generic_complete (csharp : Bool) (field target : Nat) (valid : 5 ≤ field)
    (room : csharp = true → 4*genericCutoff field target ≤ 2147483647) :
    ∃ values, Meaning field target (genericCutoff field target) 2 1 (fuel target) (compute csharp field target) values ∧
      (compute csharp field target).work ≤ genericBudget csharp field target := by
  have threshold := SchoofPrimeProductBound.threshold (max field (target+1))
  have cutoffLarge : 2 ≤ genericCutoff field target := by unfold genericCutoff; omega
  have wide := SchoofPrimeProductBound.generic_stopping_target field target (by omega)
  obtain ⟨values, meaning⟩ := compute_complete csharp field target (genericCutoff field target) valid cutoffLarge wide room
    (fun host => generic_fuel_fits field target (room host))
  exact ⟨values, meaning, SchoofOddSelectorWork.complete_cost csharp field target _ cutoffLarge wide room⟩

theorem curve_complete (csharp : Bool) (field target : Nat) (valid : 5 ≤ field) (within : target ≤ 4*field)
    (room : csharp = true → 4*curveCutoff field ≤ 2147483647) :
    ∃ values, Meaning field target (curveCutoff field) 2 1 (fuel target) (compute csharp field target) values ∧
      (compute csharp field target).work ≤ curveBudget csharp field target := by
  have threshold := SchoofPrimeProductBound.threshold field
  have cutoffLarge : 2 ≤ curveCutoff field := by unfold curveCutoff; omega
  have product := SchoofPrimeProductBound.product_wide field (by omega)
  have wide : 2*target < SchoofPrimeProductFinite.product (curveCutoff field) field := by unfold curveCutoff; omega
  obtain ⟨values, meaning⟩ := compute_complete csharp field target (curveCutoff field) valid cutoffLarge wide room
    (fun host => curve_fuel_fits field target within (room host))
  exact ⟨values, meaning, SchoofOddSelectorWork.complete_cost csharp field target _ cutoffLarge wide room⟩

theorem curve_complete_bits (csharp : Bool) (field target : Nat) (valid : 5 ≤ field) (within : target ≤ 4*field)
    (bits : csharp = true → field.size ≤ 33550335) :
    ∃ values, Meaning field target (curveCutoff field) 2 1 (fuel target) (compute csharp field target) values ∧
      (compute csharp field target).work ≤ curveBudget csharp field target :=
  curve_complete csharp field target valid within (fun host => SchoofPrimeProductBound.int32_search_domain field (bits host))

end Cryptopals.SchoofOddSelectorPublic
