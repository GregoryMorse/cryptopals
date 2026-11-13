import SchoofNextAuxiliaryMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Original-input cost and total tested-candidate bounds for the actual
characteristic skip. The second search is paid only on that source branch;
its public allowance uses twice the original previous value, never an
observed favorable next prime. Rejected/overflowed entry is priced too. -/
namespace Cryptopals.SchoofNextAuxiliaryWork

open SchoofNextAuxiliaryProgram

def comparisonBudget (field previous : Nat) : Nat := ((2*previous).size+field.size+1)^2+4
def budget (csharp : Bool) (field : Nat) (previous : Int) : Nat :=
  SchoofNextPrimeWork.budget csharp previous+comparisonBudget field previous.toNat+
    SchoofNextPrimeWork.budget csharp ((2*previous.toNat : Nat) : Int)+4

def candidateCount (csharp : Bool) (field : Nat) (previous : Int) : Nat :=
  let first := SchoofNextPrimeProgram.compute csharp previous
  first.tested+match first.result with
    | .error _ => 0
    | .ok prime => if prime = field then (SchoofNextPrimeProgram.compute csharp (prime : Int)).tested else 0

theorem comparison_complete_cost (field previous prime : Nat) (within : prime ≤ 2*previous) :
    comparisonCost field prime ≤ comparisonBudget field previous := by
  have fee := SchoofTrialPrimeWork.fee_bound prime field (2*previous).size field.size
    (Nat.size_le_size within) (Nat.le_refl _)
  unfold comparisonCost comparisonBudget
  omega

theorem complete_cost (csharp : Bool) (field : Nat) (previous : Int) :
    (compute csharp field previous).work ≤ budget csharp field previous := by
  have first := SchoofNextPrimeWork.complete_cost csharp previous
  unfold compute
  dsimp only
  split
  · dsimp only [budget]
    omega
  · rename_i prime returned
    have meaning := SchoofNextPrimeMeaning.returned_properties csharp previous prime returned
    have compared := comparison_complete_cost field previous.toNat prime meaning.2.2.2.2.1
    have second := (SchoofNextPrimeWork.complete_cost csharp (prime : Int)).trans
      (SchoofNextPrimeWork.budget_mono csharp prime (2*previous.toNat) meaning.2.2.2.2.1)
    split <;> dsimp only [budget] <;> omega

theorem candidate_count_bound (csharp : Bool) (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 4*previous.toNat ≤ 2147483647) :
    candidateCount csharp field previous ≤ 3*previous.toNat := by
  have firstRoom : csharp = true → 2*previous.toNat ≤ 2147483647 := fun host => by
    have room := representable host
    omega
  obtain ⟨prime, returned, _, lower, upper, _⟩ := SchoofNextPrimeMeaning.compute_completes csharp previous positive firstRoom
  have first := (SchoofNextPrimeMeaning.compute_counts csharp previous positive firstRoom).1
  simp only [candidateCount, returned]
  by_cases same : prime = field
  · have second := (SchoofNextPrimeMeaning.compute_counts csharp (prime : Int) (by omega)
      (fun host => by have room := representable host; simp only [Int.toNat_natCast]; omega)).1
    simp only [Int.toNat_natCast] at second
    simp only [same] at second
    simp only [same, ↓reduceIte]
    omega
  · simp only [same, ↓reduceIte, Nat.add_zero]
    omega

end Cryptopals.SchoofNextAuxiliaryWork
