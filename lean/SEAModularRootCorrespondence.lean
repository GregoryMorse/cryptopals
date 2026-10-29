import SEAModularRootEntryWork

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The charged entry agrees with the established prime-field root
algorithm, including its explicit bounded-search failure. Correctness,
exhaustion and complete work are kept as separate statements. -/
namespace Cryptopals.SEAModularRootCorrespondence

open SEAModularRootEntryWork SEATonelliParameters59 SEAManualSquareRoot59

theorem slow_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (limit : Nat) (value : ZMod p) (euler : value^((p-1)/2)=1) :
    (slow csharp p limit value).value=
      match nonresidueScan p limit 2 with
      | none => .error ()
      | some candidate => match SEATonelliLoop59.run (tonelliState p value candidate) with
        | none => .error ()
        | some result => .ok (some (SEATonelliSource59.canonicalRoot p result.1)) := by
  unfold slow
  dsimp only
  rw [SEATonelliNonresidueWork.scan_erasure]
  cases found : nonresidueScan p limit 2 with
  | none => rfl
  | some candidate =>
    dsimp only
    rw [SEATonelliOuterWork.loop_erasure]
    dsimp only [tonelliState]
    cases completed : SEATonelliLoop59.run
        (SEATonelliSource59.initial value (candidate : ZMod p) (splitTwos (p-1)).1 (splitTwos (p-1)).2) with
    | none => rfl
    | some result =>
      dsimp only
      have nonresidue := (nonresidue_scan_some p limit 2 candidate found).2.2.2
      have square := tonelli_returned_square p large value candidate euler nonresidue result.1 result.2 completed
      exact finish_value p value result.1 square

theorem compute_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (input : Int) :
    (compute csharp p limit input).value=manualRoot p limit (input : ZMod p) := by
  rw [compute,manualRoot]
  dsimp only
  by_cases two : p=2
  · simp only [ite_eq_left two]
  · simp only [ite_eq_right two]
    by_cases zero : (input : ZMod p)=0
    · simp only [ite_eq_left zero]
    · simp only [ite_eq_right zero]
      by_cases euler : (input : ZMod p)^((p-1)/2)=1
      · simp only [SEAModularRootPowerWork.eulerExponent,ne_eq,euler,not_true_eq_false,ite_false]
        by_cases shortcut : p%4=3
        · simp only [ite_eq_left shortcut]
          exact finish_value p (input : ZMod p) ((input : ZMod p)^((p+1)/4))
            (SEATonelliSource59.shortcut_square (input : ZMod p) p shortcut euler)
        · simp only [ite_eq_right shortcut]
          exact slow_value csharp p (by have := (Fact.out : Nat.Prime p).two_le; omega) limit (input : ZMod p) euler
      · simp only [SEAModularRootPowerWork.eulerExponent,ne_eq,euler,not_false_eq_true,ite_true]

theorem host_output_agreement (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) (input : Int) :
    (compute false p limit input).value=(compute true p limit input).value := by
  rw [compute_erasure,compute_erasure]

theorem returned_root_sound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit : Nat) (input : Int) (root : Nat)
    (returned : (compute csharp p limit input).value=.ok (some root)) :
    (root : ZMod p)^2=(input : ZMod p) ∧ root < p := by
  rw [compute_erasure] at returned
  by_cases two : p=2
  · subst p
    rw [manualRoot,ite_eq_left rfl] at returned
    have same := Option.some.inj (Except.ok.inj returned)
    subst root
    exact (manual_root_two limit (input : ZMod 2)).2
  · exact manual_root_sound p (by have := (Fact.out : Nat.Prime p).two_le; omega) limit _ root returned

theorem bounded_execution (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (limit inputBits : Nat) (input : Int) (hl : limit ≤ p.size) (hi : input.natAbs.size ≤ inputBits) :
    (compute csharp p limit input).work ≤ budget csharp p limit inputBits ∧
      ∀ root, (compute csharp p limit input).value=.ok (some root) →
        (root : ZMod p)^2=(input : ZMod p) ∧ root < p :=
  ⟨complete_cost csharp p limit inputBits input hl hi,fun root returned => returned_root_sound csharp p limit input root returned⟩

theorem exhausted_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (limit : Nat) (input : Int) (nonzero : (input : ZMod p)≠0)
    (euler : (input : ZMod p)^((p-1)/2)=1) (slow : p%4≠3) :
    (compute csharp p limit input).value=.error () ↔ nonresidueScan p limit 2=none := by
  rw [compute_erasure]
  exact slow_error_iff_nonresidue_exhausted p large limit _ nonzero euler slow

theorem none_iff_nonsquare (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (limit : Nat) (input : Int) :
    (compute csharp p limit input).value=.ok none ↔ ¬IsSquare (input : ZMod p) := by
  rw [compute_erasure]
  exact manual_none_iff_nonsquare p large limit _

theorem bounded_square_completion (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (limit inputBits : Nat) (input : Int) (hl : limit ≤ p.size) (hi : input.natAbs.size ≤ inputBits)
    (square : IsSquare (input : ZMod p))
    (available : p%4≠3 → ∃ candidate, nonresidueScan p limit 2=some candidate) :
    ∃ root, (compute csharp p limit input).value=.ok (some root) ∧
      (root : ZMod p)^2=(input : ZMod p) ∧ root < p ∧
      (compute csharp p limit input).work ≤ budget csharp p limit inputBits := by
  obtain ⟨root,returned,verified,range⟩ := manual_square_completes p large limit (input : ZMod p) square available
  exact ⟨root,by rw [compute_erasure]; exact returned,verified,range,complete_cost csharp p limit inputBits input hl hi⟩

end Cryptopals.SEAModularRootCorrespondence
