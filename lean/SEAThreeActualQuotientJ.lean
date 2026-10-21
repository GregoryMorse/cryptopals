import SEAThreeActualQuotient
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Isogeny

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The normalized level-three quotient has the eta parameter's
prescribed target invariant, now for an actual Vélu quotient. -/
namespace Cryptopals.SEAThreeActualQuotientJ

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeActualQuotient
open Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

theorem actual_three_quotient_j {F : Type*} [Field F] [DecidableEq F]
    (t h : F) (cube : t ^ 3 = h + 27)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzero : h ≠ 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    let W := shortCurve (sourceA t) (sourceB t)
    letI := short_source_is_elliptic t two three
      (by rw [cube]; simpa using nonzero)
    let P := Point.equivBaseChangeSelf W (markedPoint t two three)
    letI := cyclicFintype P 1 (marked_base_order t two three)
    (veluCurve W (AddSubgroup.zmultiples P)).j = quotientJ h := by
  let W := shortCurve (sourceA t) (sourceB t)
  have disc : t ^ 3 - 27 ≠ 0 := by
    rw [cube]
    simpa using nonzero
  letI : W.IsElliptic := short_source_is_elliptic t two three disc
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  letI := cyclicFintype P 1 (marked_base_order t two three)
  have quotient := actual_three_quotient t two three disc denominators
  dsimp only at quotient ⊢
  simp only [quotient]
  exact short_target_j_eq_quotientJ t h cube two three nonzero

end Cryptopals.SEAThreeActualQuotientJ
