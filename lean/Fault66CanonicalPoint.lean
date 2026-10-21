import Fault66CanonicalRoot

set_option linter.style.haveILetI false

/-! Mathematical point-lift specification for the Challenge 66 curve.
The source Tonelli–Shanks loops should refine this specification. -/
namespace Cryptopals.FaultOracle

open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point

set_option maxRecDepth 10000 in
noncomputable def canonicalPointFromX (x : Nat) : Option Point := by
  classical
  letI : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
    ⟨PrattField.published_field_prime_literal⟩
  let coordinate : F := x
  let rhs : F := coordinate ^ 3 - 95051 * coordinate + 11279326
  exact (canonicalSquareRoot
      233970423115425145524320034830162017933 rhs).bind fun root =>
    let ordinate : F := root
    if onCurve : (curve 11279326).Equation coordinate ordinate then
      some (.some coordinate ordinate
        ((curve 11279326).equation_iff_nonsingular.mp onCurve))
    else none

set_option maxRecDepth 10000 in
theorem canonical_point_from_x_of_square
    (x : Nat) (y : F)
    (square : y * y =
      (x : F) ^ 3 - 95051 * (x : F) + 11279326)
    (minimal : y.val ≤ (-y).val)
    (onCurve : (curve 11279326).Equation (x : F) y) :
    canonicalPointFromX x = some (.some (x : F) y
      ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  classical
  letI : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
    ⟨PrattField.published_field_prime_literal⟩
  let rhs : F := (x : F) ^ 3 - 95051 * (x : F) + 11279326
  have root : canonicalSquareRoot
      233970423115425145524320034830162017933
      rhs = some y :=
    canonical_square_root_of_solution _ rhs y square minimal
  dsimp only [rhs] at root
  simp only [canonicalPointFromX, root]
  change (if tested : (curve 11279326).Equation (x : F) y then
      some (WeierstrassCurve.Affine.Point.some (x : F) y
        ((curve 11279326).equation_iff_nonsingular.mp tested) : Point)
      else none) =
    some (WeierstrassCurve.Affine.Point.some (x : F) y
      ((curve 11279326).equation_iff_nonsingular.mp onCurve) : Point)
  simp [onCurve]

end Cryptopals.FaultOracle
