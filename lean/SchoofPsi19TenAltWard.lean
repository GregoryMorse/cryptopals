import SchoofPsi19TenAltAbstract
import SchoofPsi19TenAltRecurrences

/-! Ward's 8-versus-2 cross identity, derived from the concrete
division-polynomial recurrence rather than a finite-field lookup. -/
namespace Cryptopals.SchoofPsi19TenAltWard

open Cryptopals.SchoofTorsionRing

theorem ward_ten_six_cross
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (9 : ℤ) *
        (shortCurve a b).preΨ (7 : ℤ) -
      (shortCurve a b).Ψ₃ *
        (shortCurve a b).preΨ (8 : ℤ) ^ 2 =
      (shortCurve a b).preΨ (10 : ℤ) *
        (shortCurve a b).preΨ (6 : ℤ) := by
  let W := shortCurve a b
  let f := (4 * cubic a b) ^ 2
  let c := W.Ψ₃
  let d := W.preΨ₄
  let p5 := W.preΨ (5 : ℤ)
  let p6 := W.preΨ (6 : ℤ)
  let p7 := W.preΨ (7 : ℤ)
  let p8 := W.preΨ (8 : ℤ)
  let p9 := W.preΨ (9 : ℤ)
  let p10 := W.preΨ (10 : ℤ)
  exact Cryptopals.SchoofPsi19TenAltAbstract.ward_cross
    f c d p5 p6 p7 p8 p9 p10
    (SchoofPsi19TenAltRecurrences.psi5 a b)
    (SchoofPsi19TenAltRecurrences.psi6 a b)
    (SchoofPsi19TenAltRecurrences.psi7 a b)
    (SchoofPsi19TenAltRecurrences.psi8 a b)
    (SchoofPsi19TenAltRecurrences.psi9 a b)
    (SchoofPsi19TenAltRecurrences.psi10 a b)

end Cryptopals.SchoofPsi19TenAltWard
