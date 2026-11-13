import SchoofNextAuxiliaryWork

set_option autoImplicit false
set_option Elab.async false

/-! Both host routes return the same least prime on their supported
numerical domain. C# doubling, initial/final cursors, increments and
every trial call stay representable; overflow is an explicit earlier
source branch, not a probabilistic or search-completeness failure. -/
namespace Cryptopals.SchoofNextPrimeHost

open SchoofNextPrimeProgram

theorem least_unique (previous left right : Nat) (leftPrime : Nat.Prime left) (rightPrime : Nat.Prime right)
    (leftAfter : previous < left) (rightAfter : previous < right)
    (leftLeast : ∀ candidate, previous < candidate → candidate < left → ¬ Nat.Prime candidate)
    (rightLeast : ∀ candidate, previous < candidate → candidate < right → ¬ Nat.Prime candidate) : left = right := by
  by_contra different
  rcases lt_or_gt_of_ne different with before | after
  · exact rightLeast left leftAfter before leftPrime
  · exact leftLeast right rightAfter after rightPrime

theorem policies_agree (previous : Int) (positive : 1 ≤ previous) (room : 2*previous.toNat ≤ 2147483647) :
    (compute false previous).result = (compute true previous).result := by
  obtain ⟨left, leftReturned, leftPrime, leftAfter, _, leftLeast⟩ :=
    SchoofNextPrimeMeaning.compute_completes false previous positive (by intro impossible; cases impossible)
  obtain ⟨right, rightReturned, rightPrime, rightAfter, _, rightLeast⟩ :=
    SchoofNextPrimeMeaning.compute_completes true previous positive (fun _ => room)
  have same := least_unique previous.toNat left right leftPrime rightPrime leftAfter rightAfter leftLeast rightLeast
  rw [leftReturned, rightReturned, same]

theorem auxiliary_policies_agree (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (room : 4*previous.toNat ≤ 2147483647) :
    (SchoofNextAuxiliaryProgram.compute false field previous).result =
      (SchoofNextAuxiliaryProgram.compute true field previous).result := by
  obtain ⟨left, leftReturned, leftPrime, leftAfter, _, leftDistinct, leftLeast⟩ :=
    SchoofNextAuxiliaryMeaning.completes false field previous positive (by intro impossible; cases impossible)
  obtain ⟨right, rightReturned, rightPrime, rightAfter, _, rightDistinct, rightLeast⟩ :=
    SchoofNextAuxiliaryMeaning.completes true field previous positive (fun _ => room)
  have same := SchoofNextAuxiliaryMeaning.least_unique field previous.toNat left right leftPrime rightPrime
    leftAfter rightAfter leftDistinct rightDistinct leftLeast rightLeast
  rw [leftReturned, rightReturned, same]

theorem int32_setup (previous : Int) (room : 2*previous.toNat ≤ 2147483647) :
    previous.toNat+1 ≤ 2147483647 ∧ 2*previous.toNat ≤ 2147483646 ∧ 2*previous.toNat+1 ≤ 2147483647 := by
  omega

theorem int32_scan_operands (upper start current : Nat) (upperFits : upper ≤ 2147483646)
    (startFits : start ≤ upper+1) (reached : start ≤ current ∧ current ≤ (scan true upper start).cursor) :
    current ≤ 2147483647 ∧ (current ≤ upper → current+1 ≤ 2147483647) ∧
      (current ≤ upper → (SchoofTrialPrimeProgram.loop true current 2 (by decide)).cursor ≤ 46341) := by
  have bounds := SchoofNextPrimeMeaning.scan_bounds true upper start
  have currentFits : current ≤ 2147483647 := by omega
  refine ⟨currentFits, fun active => by omega, ?_⟩
  intro _
  exact (SchoofTrialPrimeHost.int32_loop_counters current currentFits).1

theorem int32_entry_counters (previous : Int) (positive : 1 ≤ previous) (room : 2*previous.toNat ≤ 2147483647) :
    (compute true previous).tested ≤ 1073741823 ∧ (compute true previous).cursor ≤ 2147483647 := by
  have counted := SchoofNextPrimeMeaning.compute_counts true previous positive (fun _ => room)
  omega

theorem int32_skip_searches (field : Nat) (previous : Int) (positive : 1 ≤ previous)
    (room : 4*previous.toNat ≤ 2147483647) :
    SchoofNextAuxiliaryWork.candidateCount true field previous ≤ 1610612733 ∧
      (SchoofNextAuxiliaryProgram.compute true field previous).searches ≤ 2 := by
  have count := SchoofNextAuxiliaryWork.candidate_count_bound true field previous positive (fun _ => room)
  exact ⟨by omega, (SchoofNextAuxiliaryProgram.searches_bound true field previous).2⟩

end Cryptopals.SchoofNextPrimeHost
