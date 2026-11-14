import CurveAuxiliarySharpProduct
import SchoofGeneratedAuxiliaryPrefix
import SchoofClassicalSelectorPublic

set_option autoImplicit false
set_option Elab.async false

/-! The same actual classical/odd traversals have the sharper cutoff.
Only their proof envelope changes; no source fuel, prime stream or
runtime selector is replaced. Original search representability is reused. -/
namespace Cryptopals.CurveAuxiliarySharpSelectors

open SchoofOddSelectorPublic (curveCutoff)

theorem room (field verification : Nat)
    (allocated : CurveAuxiliarySharpProduct.allocation field verification ≤ 2147483647) :
    4*curveCutoff field ≤ 2147483647 := by
  have factor : 2 ≤ CurveAuxiliarySharpProduct.bound field+verification+2 := by omega
  have scaled := Nat.mul_le_mul_left (4*CurveAuxiliarySharpProduct.bound field) factor
  have small : 8*CurveAuxiliarySharpProduct.bound field ≤ 2147483647 := by
    unfold CurveAuxiliarySharpProduct.allocation at allocated
    nlinarith
  dsimp only [curveCutoff,SchoofPrimeProductBound.bound,CurveAuxiliarySharpProduct.bound] at small ⊢
  omega

theorem odd_complete (csharp : Bool) (field target : Nat) (valid : 5 ≤ field) (within : target ≤ 4*field)
    (fits : csharp = true → 4*curveCutoff field ≤ 2147483647) :
    ∃ values, SchoofOddSelectorMeaning.Meaning field target (CurveAuxiliarySharpProduct.bound field) 2 1
      (SchoofOddSelectorProgram.fuel target) (SchoofOddSelectorProgram.compute csharp field target) values ∧
      (SchoofOddSelectorProgram.compute csharp field target).work ≤
        SchoofOddSelectorWork.budget csharp field target (CurveAuxiliarySharpProduct.bound field) := by
  have threshold := CurveAuxiliarySharpProduct.threshold field
  have wide := CurveAuxiliarySharpProduct.target_wide field target (by omega) within
  have sharpRoom : csharp = true → 4*CurveAuxiliarySharpProduct.bound field ≤ 2147483647 :=
    fun host => CurveAuxiliarySharpProduct.search_room field (fits host)
  obtain ⟨values,meaning⟩ := SchoofOddSelectorMeaning.compute_complete csharp field target (CurveAuxiliarySharpProduct.bound field)
    valid (by omega) wide sharpRoom (fun host => SchoofOddSelectorPublic.curve_fuel_fits field target within (fits host))
  exact ⟨values,meaning,SchoofOddSelectorWork.complete_cost csharp field target _ (by omega) wide sharpRoom⟩

theorem classical_complete (csharp : Bool) (field target : Nat) (valid : 3 ≤ field) (within : target ≤ 4*field)
    (fits : csharp = true → 4*curveCutoff field ≤ 2147483647) :
    ∃ values, SchoofClassicalSelectorPublic.Completed csharp field target (CurveAuxiliarySharpProduct.bound field) values := by
  have threshold := CurveAuxiliarySharpProduct.threshold field
  have smaller := CurveAuxiliarySharpProduct.below_padded field
  exact SchoofClassicalSelectorPublic.complete csharp field target (CurveAuxiliarySharpProduct.bound field) valid (by omega)
    (CurveAuxiliarySharpProduct.target_wide field target valid within) (fun host => by have large := fits host; change 4*SchoofPrimeProductBound.bound field ≤ _ at large; omega)

variable {p : Nat} [Fact (Nat.Prime p)]

theorem typed_complete (csharp : Bool) (target : Nat) (valid : 5 ≤ p) (within : target ≤ 4*p)
    (fits : csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix (p := p) csharp target (CurveAuxiliarySharpProduct.bound p) values steps := by
  have threshold := CurveAuxiliarySharpProduct.threshold p
  exact SchoofGeneratedAuxiliaryPrefix.complete csharp target (CurveAuxiliarySharpProduct.bound p) valid (by omega)
    (CurveAuxiliarySharpProduct.target_wide p target (by omega) within)
    (fun host => CurveAuxiliarySharpProduct.search_room p (fits host))
    (fun host => SchoofOddSelectorPublic.curve_fuel_fits p target within (fits host))

end Cryptopals.CurveAuxiliarySharpSelectors
