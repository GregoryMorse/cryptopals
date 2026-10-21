import SEAControllerCombinationList
import SEAControllerTwoList

set_option autoImplicit false

/-! The exact `r1`/`r2` integer formulas following the two host
`_combinations` calls.  The left representative is centered; the right
representative is nonnegative and is also emitted minus its modulus. -/
namespace Cryptopals.SEAControllerSignedIndices

def canonicalIndex (value trace _multiplier inverse ell : Int) : Int :=
  ((value - trace) * inverse) % ell

def centered (r ell : Int) : Int :=
  if ell < 2 * r then r - ell else r

def leftIndex (value trace multiplier inverse ell : Int) : Int :=
  centered (canonicalIndex value trace multiplier inverse ell) ell

def rightIndex (value trace multiplier inverse ell : Int) : Int :=
  canonicalIndex value trace multiplier inverse ell

theorem centered_mod (r ell : Int) : centered r ell % ell = r % ell := by
  by_cases h : ell < 2 * r
  · simp [centered, h, Int.sub_emod_right]
  · simp [centered, h]

theorem left_index_window (value trace multiplier inverse ell : Int)
    (positive : 0 < ell) :
    -ell ≤ 2 * leftIndex value trace multiplier inverse ell ∧
      2 * leftIndex value trace multiplier inverse ell ≤ ell := by
  have nonnegative : 0 ≤ canonicalIndex value trace multiplier inverse ell :=
    Int.emod_nonneg _ (ne_of_gt positive)
  have under : canonicalIndex value trace multiplier inverse ell < ell :=
    Int.emod_lt_of_pos _ positive
  by_cases h : ell < 2 * canonicalIndex value trace multiplier inverse ell
  · simp only [leftIndex, centered, h, ite_true]
    omega
  · simp only [leftIndex, centered, h, ite_false]
    omega

theorem right_index_window (value trace multiplier inverse ell : Int)
    (positive : 0 < ell) :
    0 ≤ rightIndex value trace multiplier inverse ell ∧
      rightIndex value trace multiplier inverse ell < ell := by
  exact ⟨Int.emod_nonneg _ (ne_of_gt positive),
    Int.emod_lt_of_pos _ positive⟩

theorem left_index_matches_value (value trace multiplier inverse ell : Int)
    (inverseCorrect : multiplier * inverse ≡ 1 [ZMOD ell]) :
    (trace + multiplier * leftIndex value trace multiplier inverse ell) % ell =
      value % ell := by
  have qCorrect : leftIndex value trace multiplier inverse ell ≡
      (value - trace) * inverse [ZMOD ell] := by
    change leftIndex value trace multiplier inverse ell % ell =
      ((value - trace) * inverse) % ell
    simp only [leftIndex, canonicalIndex, centered_mod, Int.emod_emod]
  have productCorrect : multiplier * leftIndex value trace multiplier inverse ell ≡
      value - trace [ZMOD ell] := by
    calc
      multiplier * leftIndex value trace multiplier inverse ell ≡
          multiplier * ((value - trace) * inverse) [ZMOD ell] :=
        qCorrect.mul_left multiplier
      _ = (value - trace) * (multiplier * inverse) := by ring
      _ ≡ (value - trace) * 1 [ZMOD ell] := inverseCorrect.mul_left _
      _ = value - trace := by ring
  have sumCorrect := productCorrect.add_left trace
  calc
    (trace + multiplier * leftIndex value trace multiplier inverse ell) % ell =
        (trace + (value - trace)) % ell := sumCorrect.eq
    _ = value % ell := by congr 1; omega

theorem right_index_matches_value (value trace multiplier inverse ell : Int)
    (inverseCorrect : multiplier * inverse ≡ 1 [ZMOD ell]) :
    (trace + multiplier * rightIndex value trace multiplier inverse ell) % ell =
      value % ell := by
  have qCorrect : rightIndex value trace multiplier inverse ell ≡
      (value - trace) * inverse [ZMOD ell] := Int.mod_modEq _ _
  have productCorrect : multiplier * rightIndex value trace multiplier inverse ell ≡
      value - trace [ZMOD ell] := by
    calc
      multiplier * rightIndex value trace multiplier inverse ell ≡
          multiplier * ((value - trace) * inverse) [ZMOD ell] :=
        qCorrect.mul_left multiplier
      _ = (value - trace) * (multiplier * inverse) := by ring
      _ ≡ (value - trace) * 1 [ZMOD ell] := inverseCorrect.mul_left _
      _ = value - trace := by ring
  have sumCorrect := productCorrect.add_left trace
  calc
    (trace + multiplier * rightIndex value trace multiplier inverse ell) % ell =
        (trace + (value - trace)) % ell := sumCorrect.eq
    _ = value % ell := by congr 1; omega

end Cryptopals.SEAControllerSignedIndices
