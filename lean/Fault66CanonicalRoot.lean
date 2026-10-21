import ConcreteCurveBase
import Mathlib.Algebra.Ring.Commute

/-! Mathematical specification of the smaller modular square root returned
by the Python/C# point-lifting routines. This does not yet refine their
Tonelli–Shanks loops. -/
namespace Cryptopals.FaultOracle

noncomputable def canonicalSquareRoot (p : Nat) [Fact (Nat.Prime p)]
    (value : ZMod p) : Option (ZMod p) := by
  classical
  exact if existsRoot : ∃ root : ZMod p, root * root = value then
    let root := Classical.choose existsRoot
    some (if root.val ≤ (-root).val then root else -root)
  else none

theorem canonical_square_root_sound
    (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p)
    (found : canonicalSquareRoot p value = some root) :
    root * root = value := by
  classical
  unfold canonicalSquareRoot at found
  by_cases existsRoot : ∃ candidate : ZMod p, candidate * candidate = value
  · simp only [dite_eq_left existsRoot] at found
    let chosen := Classical.choose existsRoot
    change some (if chosen.val ≤ (-chosen).val then chosen else -chosen) =
      some root at found
    have square : chosen * chosen = value := Classical.choose_spec existsRoot
    by_cases smaller : chosen.val ≤ (-chosen).val
    · simp only [smaller, ↓reduceIte, Option.some.injEq] at found
      rw [← found]
      exact square
    · simp only [smaller, ↓reduceIte, Option.some.injEq] at found
      rw [← found]
      simpa only [mul_neg, neg_mul, neg_neg] using square
  · simp [dite_eq_right existsRoot] at found

theorem canonical_square_root_of_solution
    (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p)
    (square : root * root = value)
    (canonical : root.val ≤ (-root).val) :
    canonicalSquareRoot p value = some root := by
  classical
  unfold canonicalSquareRoot
  split_ifs with existsRoot
  · let chosen := Classical.choose existsRoot
    have chosenSquare : chosen * chosen = value := Classical.choose_spec existsRoot
    have sameSquare : chosen ^ 2 = root ^ 2 := by
      calc
        chosen ^ 2 = value := by simpa [pow_two] using chosenSquare
        _ = root ^ 2 := by simpa [pow_two] using square.symm
    rcases eq_or_eq_neg_of_sq_eq_sq chosen root sameSquare with same | opposite
    · change some (if chosen.val ≤ (-chosen).val then chosen else -chosen) =
          some root
      rw [same]
      simp [canonical]
    · have canonicalNeg :
          (if (-root).val ≤ (-(-root)).val then -root else -(-root)) =
            root := by
        simp only [neg_neg]
        by_cases reverse : (-root).val ≤ root.val
        · have equalVals : root.val = (-root).val :=
            Nat.le_antisymm canonical reverse
          have equalRoots : root = -root :=
            (ZMod.val_injective p) equalVals
          simp [← equalRoots]
        · simp [reverse]
      change some (if chosen.val ≤ (-chosen).val then chosen else -chosen) =
        some root
      rw [opposite]
      exact congrArg some canonicalNeg
  · exact False.elim (existsRoot ⟨root, square⟩)

end Cryptopals.FaultOracle
