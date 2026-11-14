import SchoofSelectorPrefixFacts
import SchoofSelectorSearchBounds

set_option autoImplicit false
set_option Elab.async false

/-! Exact telescoping candidate counts for odd selection and maximum
actually tested candidates. The characteristic is tested once, and the
second raw search resumes immediately after it without repeated tests. -/
namespace Cryptopals.SchoofOddSelectorSearchBounds

open SchoofOddSelectorProgram SchoofOddSelectorDomain

theorem auxiliary_tested_exact (csharp : Bool) (field : Nat) (previous : Int) (next : Nat)
    (returned : (SchoofNextAuxiliaryProgram.compute csharp field previous).result = .ok next) :
    SchoofNextAuxiliaryWork.candidateCount csharp field previous = next-previous.toNat := by
  cases found : (SchoofNextPrimeProgram.compute csharp previous).result with
  | error reason =>
      have impossible : Except.error reason = (Except.ok next : Except SchoofNextPrimeProgram.Failure Nat) := by
        simpa only [SchoofNextAuxiliaryProgram.compute, found] using returned
      cases impossible
  | ok first =>
      have firstProperties := SchoofNextPrimeMeaning.returned_properties csharp previous first found
      have before := firstProperties.2.2.2.1
      have firstCount := (SchoofSelectorSearchBounds.raw_cursor csharp previous first found).2
      by_cases same : first = field
      · have secondReturned : (SchoofNextPrimeProgram.compute csharp (first : Int)).result = .ok next := by
          simpa only [SchoofNextAuxiliaryProgram.compute, found, ite_eq_left same] using returned
        have after := (SchoofNextPrimeMeaning.returned_properties csharp (first : Int) next secondReturned).2.2.2.1
        have secondCount := (SchoofSelectorSearchBounds.raw_cursor csharp (first : Int) next secondReturned).2
        simp only [Int.toNat_natCast] at after secondCount
        simp only [SchoofNextAuxiliaryWork.candidateCount, found, ite_eq_left same, firstCount, secondCount]
        omega
      · have accepted : (Except.ok first : Except SchoofNextPrimeProgram.Failure Nat) = .ok next := by
          simpa only [SchoofNextAuxiliaryProgram.compute, found, ite_eq_right same] using returned
        have equal := Except.ok.inj accepted
        subst next
        simp only [SchoofNextAuxiliaryWork.candidateCount, found, ite_eq_right same, Nat.add_zero, firstCount]

attribute [local irreducible] loop SchoofNextAuxiliaryProgram.compute

theorem loop_tested_exact (csharp : Bool) (field target cutoff capacity fuel previous modulus count : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) :
    previous ≤ (loop csharp field target capacity fuel previous modulus count).previous ∧
      (loop csharp field target capacity fuel previous modulus count).tested =
        (loop csharp field target capacity fuel previous modulus count).previous-previous := by
  induction fuel generalizing previous modulus count with
  | zero =>
      rw [loop]
      split <;> exact ⟨Nat.le_refl _, (Nat.sub_self _).symm⟩
  | succ fuel ih =>
      rw [loop]
      dsimp only
      split
      · exact ⟨Nat.le_refl _, (Nat.sub_self _).symm⟩
      · rename_i narrow
        obtain ⟨next, returned, _, lower, _, _, _, nextDomain⟩ := advance csharp field target cutoff previous modulus domain wide (by omega) room
        have later := ih next (modulus*next) (count+1) nextDomain
        have paid := auxiliary_tested_exact csharp field (previous : Int) next returned
        simp only [Int.toNat_natCast] at paid
        simp only [returned]
        refine ⟨Nat.le_trans (by omega) later.1, ?_⟩
        rw [paid, later.2]
        omega

theorem compute_tested_exact (csharp : Bool) (field target cutoff : Nat) (valid : 5 ≤ field) (large : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    2 ≤ (compute csharp field target).previous ∧
      (compute csharp field target).tested = (compute csharp field target).previous-2 := by
  have exactCount := loop_tested_exact csharp field target cutoff (fuel target) (fuel target) 2 1 0
    (initial field target cutoff large) wide room
  have allowed : ¬ field < 5 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < fuel target) := by
    rintro ⟨host, overflow⟩
    have fits := fuelFits host
    omega
  simpa only [compute, allowed, safe, ↓reduceIte] using exactCount

theorem compute_tested_bounded (csharp : Bool) (field target cutoff : Nat) (valid : 5 ≤ field) (large : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    (compute csharp field target).tested ≤ cutoff-2 := by
  obtain ⟨values, meaning⟩ := SchoofOddSelectorMeaning.compute_complete csharp field target cutoff valid large wide room fuelFits
  rw [(compute_tested_exact csharp field target cutoff valid large wide room fuelFits).2]
  exact Nat.sub_le_sub_right meaning.domain.within 2

theorem reached_interval (csharp : Bool) (field target cutoff previous modulus : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field) (narrow : modulus ≤ 2*target)
    (room : csharp = true → 4*cutoff ≤ 2147483647) :
    ∃ next, (SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)).result = .ok next ∧ next ≤ cutoff ∧
      ∀ candidate ∈ SchoofSelectorSearchBounds.auxiliaryCandidates csharp field (previous : Int), candidate ≤ cutoff := by
  obtain ⟨next, returned, _, _, _, _, _, nextDomain⟩ := advance csharp field target cutoff previous modulus domain wide narrow room
  refine ⟨next, returned, nextDomain.within, ?_⟩
  intro candidate member
  exact ((SchoofSelectorSearchBounds.auxiliary_interval csharp field (previous : Int) next candidate returned).mp member).2.trans nextDomain.within

end Cryptopals.SchoofOddSelectorSearchBounds
