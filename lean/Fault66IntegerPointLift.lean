import Fault66CanonicalPoint
import Fault66CanonicalSignMath
import Fault66IntegerRhs

set_option autoImplicit false
set_option maxRecDepth 10000
set_option linter.style.haveILetI false

namespace Cryptopals.Fault66IntegerPointLift

open Cryptopals.ConcreteCurve Cryptopals.FaultOracle
open Cryptopals.Fault66IntegerRhs

private abbrev prime : Nat := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime prime) :=
  ⟨PrattField.published_field_prime_literal⟩

/-- A canonical integer root of the source polynomial yields exactly the
    affine point specified by the challenge curve. -/
theorem point_of_integer_root_certificate (x root : Nat)
    (certificate : canonicalSquareRoot prime
      ((rhsReduced (x % prime) : Nat) : F) = some (root : F)) :
    ∃ onCurve : (curve 11279326).Equation (x : F) (root : F),
      canonicalPointFromX x = some (.some (x : F) (root : F)
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  let rhsField : F := (x : F) ^ 3 - 95051 * (x : F) + 11279326
  have rootSpec : canonicalSquareRoot prime rhsField =
      some (root : F) := by
    change canonicalSquareRoot prime
      (((x : F) ^ 3 - 95051 * (x : F) + 11279326) : F) =
        some (root : F)
    rw [← normalized_rhs_cast x]
    exact certificate
  have square : (root : F) * (root : F) = rhsField :=
    canonical_square_root_sound prime rhsField (root : F) rootSpec
  have onCurve : (curve 11279326).Equation (x : F) (root : F) := by
    apply ((curve 11279326).equation_iff (x : F) (root : F)).mpr
    have squarePoly : (root : F) ^ 2 =
        (x : F) ^ 3 - 95051 * (x : F) + 11279326 := by
      simpa only [rhsField, pow_two] using square
    simp only [curve, zero_mul, add_zero]
    simpa [sub_eq_add_neg, neg_mul, add_assoc] using squarePoly
  have minimal : (root : F).val ≤ (-(root : F)).val :=
    canonical_root_minimal prime rhsField (root : F) rootSpec
  refine ⟨onCurve, ?_⟩
  apply canonical_point_from_x_of_square x (root : F)
  · simpa only [rhsField] using square
  · exact minimal
  · exact onCurve

/-- The same point is written with the source routine's reduced abscissa. -/
theorem point_of_integer_root_certificate_normalized (x root : Nat)
    (certificate : canonicalSquareRoot prime
      ((rhsReduced (x % prime) : Nat) : F) = some (root : F)) :
    ∃ onCurve : (curve 11279326).Equation
        (((x % prime : Nat) : F)) (root : F),
      canonicalPointFromX x = some (.some
        (((x % prime : Nat) : F)) (root : F)
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  obtain ⟨onCurve, point⟩ :=
    point_of_integer_root_certificate x root certificate
  have coordinate : (((x % prime : Nat) : F)) = (x : F) :=
    normalized_x_cast x
  have normalized : (curve 11279326).Equation
      (((x % prime : Nat) : F)) (root : F) := by
    simpa only [coordinate] using onCurve
  refine ⟨normalized, ?_⟩
  simpa only [coordinate] using point

/-- A nonsquare reduced integer polynomial has no affine point with this
    abscissa, matching the source `None`/`null` branch. -/
theorem point_none_of_integer_nonsquare (x : Nat)
    (nonsquare : ¬∃ root : F,
      root * root = ((rhsReduced (x % prime) : Nat) : F)) :
    canonicalPointFromX x = none := by
  let rhsField : F := (x : F) ^ 3 - 95051 * (x : F) + 11279326
  have fieldNonsquare : ¬∃ root : F, root * root = rhsField := by
    change ¬∃ root : F,
      root * root =
        (((x : F) ^ 3 - 95051 * (x : F) + 11279326) : F)
    simpa only [← normalized_rhs_cast x] using nonsquare
  have rootNone : canonicalSquareRoot prime rhsField = none := by
    cases found : canonicalSquareRoot prime rhsField with
    | none => rfl
    | some root =>
        exact False.elim (fieldNonsquare ⟨root,
          canonical_square_root_sound prime _ root found⟩)
  unfold canonicalPointFromX
  change (canonicalSquareRoot prime rhsField).bind _ = none
  rw [rootNone]
  rfl

end Cryptopals.Fault66IntegerPointLift
