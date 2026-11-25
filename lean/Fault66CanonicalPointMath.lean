import Fault66CanonicalPoint
import Fault66CanonicalSignMath

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096
set_option linter.style.haveILetI false

namespace Cryptopals.FaultOracle

open Cryptopals.ConcreteCurve

/-- Negating the ordinate preserves the short-Weierstrass equation. -/
theorem curve_equation_neg (b x y : F)
    (onCurve : (curve b).Equation x y) :
    (curve b).Equation x (-y) := by
  have equation := ((curve b).equation_iff x y).mp onCurve
  apply ((curve b).equation_iff x (-y)).mpr
  simpa [curve, pow_two, mul_neg, neg_mul] using equation

/-- Any curve point with this abscissa has a canonical lift whose ordinate
    is one of its two signs, including the zero-ordinate case. -/
theorem canonical_point_from_any_square (x : Nat) (y : F)
    (square : y * y = (x : F) ^ 3 - 95051 * (x : F) + 11279326)
    (onCurve : (curve 11279326).Equation (x : F) y) :
    ∃ chosen : F, ∃ onCurveChosen : (curve 11279326).Equation (x : F) chosen,
      (chosen = y ∨ chosen = -y) ∧ chosen.val ≤ (-chosen).val ∧
      canonicalPointFromX x = some (.some (x : F) chosen
        ((curve 11279326).equation_iff_nonsingular.mp onCurveChosen)) := by
  letI : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
    ⟨PrattField.published_field_prime_literal⟩
  obtain ⟨chosen, _, chosenSquare, minimal, signed⟩ :=
    canonical_root_of_any_square _
      ((x : F) ^ 3 - 95051 * (x : F) + 11279326) y square
  have chosenOnCurve : (curve 11279326).Equation (x : F) chosen := by
    rcases signed with same | opposite
    · simpa only [same] using onCurve
    · simpa only [opposite] using
        curve_equation_neg 11279326 (x : F) y onCurve
  exact ⟨chosen, chosenOnCurve, signed, minimal,
    canonical_point_from_x_of_square x chosen chosenSquare minimal chosenOnCurve⟩

/-- An abscissa with a nonsquare right-hand side has no lifted point. -/
theorem canonical_point_none_of_nonsquare (x : Nat)
    (nonsquare : ¬∃ y : F,
      y * y = (x : F) ^ 3 - 95051 * (x : F) + 11279326) :
    canonicalPointFromX x = none := by
  letI : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
    ⟨PrattField.published_field_prime_literal⟩
  let rhs : F := (x : F) ^ 3 - 95051 * (x : F) + 11279326
  have absent : canonicalSquareRoot
      233970423115425145524320034830162017933 rhs = none := by
    apply (canonical_root_none_iff _ rhs).mpr
    simpa only [rhs] using nonsquare
  unfold canonicalPointFromX
  change (canonicalSquareRoot
    233970423115425145524320034830162017933 rhs).bind _ = none
  rw [absent]
  rfl

/-- The self-opposite zero ordinate is returned exactly when it is on curve. -/
theorem canonical_point_zero_ordinate (x : Nat)
    (rhsZero : (x : F) ^ 3 - 95051 * (x : F) + 11279326 = 0)
    (onCurve : (curve 11279326).Equation (x : F) 0) :
    canonicalPointFromX x = some (.some (x : F) 0
      ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  apply canonical_point_from_x_of_square x 0
  · simpa using rhsZero.symm
  · simp
  · exact onCurve

end Cryptopals.FaultOracle
