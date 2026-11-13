import SchoofNextAuxiliaryProgram

set_option autoImplicit false
set_option Elab.async false

/-! The least next prime other than the characteristic. Increasing
prime-factor coverage yields the actual selected-product coprimality
invariant. No assumption that the characteristic is encountered is used. -/
namespace Cryptopals.SchoofNextAuxiliaryMeaning

open SchoofNextAuxiliaryProgram

def Least (field previous prime : Nat) : Prop :=
  ∀ candidate, previous < candidate → candidate < prime → candidate ≠ field → ¬ Nat.Prime candidate

theorem completes (csharp : Bool) (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 4*previous.toNat ≤ 2147483647) :
    ∃ prime, (compute csharp field previous).result = .ok prime ∧ Nat.Prime prime ∧
      previous.toNat < prime ∧ prime ≤ 4*previous.toNat ∧ prime ≠ field ∧ Least field previous.toNat prime := by
  obtain ⟨first, returned, prime, lower, upper, least⟩ := SchoofNextPrimeMeaning.compute_completes csharp previous positive
    (fun host => by have room := representable host; omega)
  by_cases same : first = field
  · obtain ⟨second, secondReturned, secondPrime, secondLower, secondUpper, secondLeast⟩ :=
      SchoofNextPrimeMeaning.compute_completes csharp (first : Int) (by omega)
        (fun host => by have room := representable host; simp only [Int.toNat_natCast]; omega)
    simp only [Int.toNat_natCast] at secondLower secondUpper secondLeast
    refine ⟨second, ?_, secondPrime, by omega, by omega, by omega, ?_⟩
    · simpa only [compute, returned, same, ↓reduceIte] using secondReturned
    · intro candidate after before distinct
      by_cases early : candidate < first
      · exact least candidate after early
      · have different : candidate ≠ first := fun equal => distinct (equal.trans same)
        exact secondLeast candidate (by omega) before
  · refine ⟨first, ?_, prime, lower, by omega, same, ?_⟩
    · simp only [compute, returned, same, ↓reduceIte]
    · intro candidate after before _
      exact least candidate after before

theorem returned_properties (csharp : Bool) (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 4*previous.toNat ≤ 2147483647) (prime : Nat)
    (returned : (compute csharp field previous).result = .ok prime) :
    Nat.Prime prime ∧ previous.toNat < prime ∧ prime ≤ 4*previous.toNat ∧
      prime ≠ field ∧ Least field previous.toNat prime := by
  obtain ⟨actual, found, meaning⟩ := completes csharp field previous positive representable
  have same := Except.ok.inj (found.symm.trans returned)
  simpa only [same] using meaning

theorem coprime_and_factors (csharp : Bool) (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 4*previous.toNat ≤ 2147483647) (prime modulus : Nat)
    (returned : (compute csharp field previous).result = .ok prime)
    (covered : SchoofPrimeSearch.FactorsBelow modulus previous.toNat) :
    modulus.Coprime prime ∧ SchoofPrimeSearch.FactorsBelow (modulus*prime) prime := by
  have meaning := returned_properties csharp field previous positive representable prime returned
  exact SchoofPrimeSearch.next_coprime_and_factors previous.toNat modulus prime covered meaning.1 meaning.2.1

theorem least_unique (field previous left right : Nat) (leftPrime : Nat.Prime left) (rightPrime : Nat.Prime right)
    (leftAfter : previous < left) (rightAfter : previous < right) (leftDistinct : left ≠ field) (rightDistinct : right ≠ field)
    (leftLeast : Least field previous left) (rightLeast : Least field previous right) : left = right := by
  by_contra different
  rcases lt_or_gt_of_ne different with before | after
  · exact rightLeast left leftAfter before leftDistinct leftPrime
  · exact leftLeast right rightAfter after rightDistinct rightPrime

end Cryptopals.SchoofNextAuxiliaryMeaning
