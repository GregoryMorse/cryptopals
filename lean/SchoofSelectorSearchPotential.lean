import SchoofOddSelectorDomain

set_option autoImplicit false
set_option Elab.async false

/-! A remaining-characteristic potential charges the source's second
search globally at most once, not once for each emitted prime. -/
namespace Cryptopals.SchoofSelectorSearchPotential

def remaining (field previous : Nat) : Nat := if previous < field then 1 else 0

theorem advance (csharp : Bool) (field previous next : Nat) (two : 2 ≤ previous)
    (room : csharp = true → 4*previous ≤ 2147483647)
    (returned : (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).result = .ok next) :
    (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).searches+remaining field next ≤ 1+remaining field previous := by
  obtain ⟨first, found, _, lower, _, _⟩ := SchoofNextPrimeMeaning.compute_completes csharp (previous : Int) (by omega)
    (fun host => by have fits := room host; simp only [Int.toNat_natCast]; omega)
  simp only [Int.toNat_natCast] at lower
  simp only [SchoofNextAuxiliaryProgram.compute, found] at returned ⊢
  by_cases same : first = field
  · simp only [same, ↓reduceIte] at returned ⊢
    have second := SchoofNextPrimeMeaning.returned_properties csharp (field : Int) next returned
    have after := second.2.2.2.1
    simp only [Int.toNat_natCast] at after
    have before : previous < field := by omega
    have beyond : ¬ next < field := by omega
    simp only [remaining, before, beyond, ↓reduceIte]
    decide
  · simp only [same, ↓reduceIte] at returned ⊢
    have equal := Except.ok.inj returned
    have after : previous < next := by omega
    by_cases below : next < field
    · have before : previous < field := by omega
      simp only [remaining, below, before, ↓reduceIte]
      decide
    · simp only [remaining, below, ↓reduceIte]
      omega

end Cryptopals.SchoofSelectorSearchPotential
