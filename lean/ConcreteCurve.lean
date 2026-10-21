import PrattField
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point

/-! The challenge 59 field and short-Weierstrass curves as actual Mathlib
    objects, with primality discharged by the recursive Lucas certificate. -/
namespace Cryptopals.ConcreteCurve

private def modulus : Nat := 233970423115425145524320034830162017933

instance : Fact modulus.Prime :=
  ⟨by simpa [modulus] using PrattField.published_field_prime_literal⟩

abbrev F := ZMod modulus

def curve (b : F) : WeierstrassCurve.Affine F :=
  ⟨0, 0, 0, -95051, b⟩

end Cryptopals.ConcreteCurve
