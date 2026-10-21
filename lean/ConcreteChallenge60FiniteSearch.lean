import TwistFiniteCoordinateSearch
import ConcreteChallenge60TwistCombinedExact

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The concrete twist witnesses also certify that the source-shaped finite
coordinate searches cannot reach their exhaustion branch on this fixture. -/
namespace Cryptopals.ConcreteChallenge60FiniteSearch

open ConcreteCurve TwistFiniteCoordinateSearch
open ConcreteChallenge60TwistSearch ConcreteChallenge60TwistCombinedExact

private abbrev field : Nat := 233970423115425145524320034830162017933

noncomputable def primeAccept (order input : Nat) : Bool := by
  classical
  exact if ∃ projected : F, PrimeProbe (input : F) projected order
    then true else false

noncomputable def combinedAccept (input : Nat) : Bool := by
  classical
  exact if input = 1000 ∧
      (¬ ∃ y : F, y ^ 2 = MontgomeryLadder.rhs 534 (input : F)) ∧
      (215088489666258238760691880172832029182 : F) ≠ 0 ∧
      MontgomeryLadder.hostLadderX (534 : F) (input : F)
        (233970423115425145549737651362517029924 /
          37220200115549684379403037) 128 =
            215088489666258238760691880172832029182 ∧
      MontgomeryLadder.hostLadderX (534 : F)
        215088489666258238760691880172832029182
        37220200115549684379403037 128 = 0 ∧
      ∀ q : Nat, q.Prime → q ∣ 37220200115549684379403037 →
        MontgomeryLadder.hostLadderX (534 : F)
          215088489666258238760691880172832029182
          (37220200115549684379403037 / q) 128 ≠ 0
    then true else false

private theorem prime_seed_accepted (order : Nat) (projected : F)
    (probe : PrimeProbe 6 projected order) :
    primeAccept order 6 = true := by
  classical
  have accepted : ∃ point : F, PrimeProbe (6 : F) point order :=
    ⟨projected, probe⟩
  simp [primeAccept, accepted]

theorem each_published_prime_search_succeeds :
    ∀ order ∈ [11, 107, 197, 1621, 105143, 405373, 2323367],
      (scan field 2 (primeAccept order)).isSome := by
  intro order member
  have witness : ∃ projected : F, PrimeProbe 6 projected order := by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · exact ⟨_, probe11⟩
    · exact ⟨_, probe107⟩
    · exact ⟨_, probe197⟩
    · exact ⟨_, probe1621⟩
    · exact ⟨_, probe105143⟩
    · exact ⟨_, probe405373⟩
    · exact ⟨_, probe2323367⟩
  obtain ⟨projected, probe⟩ := witness
  exact published_seed_suffices (primeAccept order)
    (prime_seed_accepted order projected probe)

theorem combined_published_search_succeeds :
    (scan field 1000 combinedAccept).isSome := by
  apply combined_seed_suffices
  classical
  have accepted : (1000 : Nat) = 1000 ∧
      (¬ ∃ y : F, y ^ 2 = MontgomeryLadder.rhs 534 1000) ∧
      (215088489666258238760691880172832029182 : F) ≠ 0 ∧
      MontgomeryLadder.hostLadderX (534 : F) 1000
        (233970423115425145549737651362517029924 /
          37220200115549684379403037) 128 =
            215088489666258238760691880172832029182 ∧
      MontgomeryLadder.hostLadderX (534 : F)
        215088489666258238760691880172832029182
        37220200115549684379403037 128 = 0 ∧
      ∀ q : Nat, q.Prime → q ∣ 37220200115549684379403037 →
        MontgomeryLadder.hostLadderX (534 : F)
          215088489666258238760691880172832029182
          (37220200115549684379403037 / q) 128 ≠ 0 :=
    ⟨rfl, combined_host_probe_valid⟩
  simpa [combinedAccept] using accepted

end Cryptopals.ConcreteChallenge60FiniteSearch
