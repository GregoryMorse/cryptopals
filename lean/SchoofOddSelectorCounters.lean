import SchoofOddSelectorMeaning
import SchoofSelectorSearchPotential

set_option autoImplicit false
set_option Elab.async false

/-! Exact source-scale search accounting. All candidate tests, including
discarded composites, are retained; the characteristic's extra search is
charged globally once by a decreasing remaining-characteristic potential. -/
namespace Cryptopals.SchoofOddSelectorCounters

open SchoofOddSelectorProgram SchoofOddSelectorDomain
open SchoofSelectorSearchPotential (remaining)

attribute [local irreducible] loop SchoofNextAuxiliaryProgram.compute

theorem searches_potential (csharp : Bool) (field target cutoff capacity fuel previous modulus count : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) :
    (loop csharp field target capacity fuel previous modulus count).searches+
      remaining field (loop csharp field target capacity fuel previous modulus count).previous ≤
      (loop csharp field target capacity fuel previous modulus count).appended+remaining field previous := by
  induction fuel generalizing previous modulus count with
  | zero =>
      rw [loop]
      split <;> exact Nat.le_refl _
  | succ fuel ih =>
      rw [loop]
      dsimp only
      split
      · exact Nat.le_refl _
      · rename_i narrow
        obtain ⟨prime, returned, _, _, _, _, _, next⟩ := SchoofOddSelectorDomain.advance csharp field target cutoff previous modulus domain wide (by omega) room
        have paid := SchoofSelectorSearchPotential.advance csharp field previous prime domain.two
          (fun host => by have fits := room host; have within := domain.within; omega) returned
        have later := ih prime (modulus*prime) (count+1) next
        simp only [returned]
        omega

theorem tests_bound (csharp : Bool) (field target cutoff capacity fuel previous modulus count : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) :
    (loop csharp field target capacity fuel previous modulus count).tested ≤
      3*cutoff*(loop csharp field target capacity fuel previous modulus count).appended := by
  induction fuel generalizing previous modulus count with
  | zero =>
      rw [loop]
      split <;> simp only [Nat.mul_zero, le_refl]
  | succ fuel ih =>
      rw [loop]
      dsimp only
      split
      · simp only [Nat.mul_zero, le_refl]
      · rename_i narrow
        obtain ⟨prime, returned, _, _, _, _, _, next⟩ := SchoofOddSelectorDomain.advance csharp field target cutoff previous modulus domain wide (by omega) room
        have paid := SchoofNextAuxiliaryWork.candidate_count_bound csharp field (previous : Int) (by have two := domain.two; omega)
          (fun host => by have fits := room host; have within := domain.within; simp only [Int.toNat_natCast]; omega)
        simp only [Int.toNat_natCast] at paid
        have scaled := Nat.mul_le_mul_left 3 domain.within
        have later := ih prime (modulus*prime) (count+1) next
        simp only [returned]
        rw [Nat.mul_add, Nat.mul_one]
        omega

end Cryptopals.SchoofOddSelectorCounters
