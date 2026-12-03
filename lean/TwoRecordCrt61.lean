import SubgroupCrt57

set_option autoImplicit false
set_option Elab.async false

/-! A two-record generalized-CRT run succeeds whenever the two
canonical residues agree modulo the period gcd. -/
namespace Cryptopals.TwoRecordCrt61

open SubgroupCrt57

theorem run_succeeds (left right : Nat) (m n : Nat)
    (mPositive : 0 < m) (nPositive : 0 < n)
    (leftWithin : left < m)
    (compatible : ((right : Int) - (left : Int)) % (m.gcd n : Int) = 0) :
    ∃ output : Int,
      run [((left : Int), m), ((right : Int), n)] =
        some (output, m.lcm n) ∧
      Canonical (output, m.lcm n) ∧
      output ≡ (left : Int) [ZMOD (m : Int)] ∧
      output ≡ (right : Int) [ZMOD (n : Int)] := by
  have initial : Canonical (0, 1) := by decide
  have first := step_recovers_actual (left : Int) 0 (left : Int) 1 m
    initial mPositive (by simp [Int.ModEq]) (Int.ModEq.refl _)
  have firstStep : step (0, 1) ((left : Int), m) = some ((left : Int), m) := by
    have lower : (0 : Int) ≤ (left : Int) := Int.natCast_nonneg left
    have upper : (left : Int) < (m : Int) := by exact_mod_cast leftWithin
    simpa only [Nat.lcm_one_left, Int.emod_eq_of_lt lower upper] using first
  have canonical : Canonical ((left : Int), m) := by
    refine ⟨mPositive, Int.natCast_nonneg left, ?_⟩
    change (left : Int) < (m : Int)
    exact_mod_cast leftWithin
  obtain ⟨output, secondStep, bounds, leftMatch, rightMatch⟩ :=
    step_succeeds_of_compatible (left : Int) (right : Int) m n
      canonical nPositive compatible
  refine ⟨output, ?_, bounds, leftMatch, rightMatch⟩
  simp [run, fold, firstStep, secondStep]

end Cryptopals.TwoRecordCrt61
