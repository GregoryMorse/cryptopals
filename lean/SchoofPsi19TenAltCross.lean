import SchoofPsi19TenAltWard

/-! The projective X cross-coordinate of 2P and 8P has precisely the
Ψ₁₀ Ψ₆ Ψ₂² factor predicted by the elliptic divisibility relation. -/
namespace Cryptopals.SchoofPsi19TenAltCross

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem two_eight_x_cross
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).Φ (8 : ℤ) *
        (shortCurve a b).ΨSq (2 : ℤ) -
      (shortCurve a b).Φ (2 : ℤ) *
        (shortCurve a b).ΨSq (8 : ℤ) =
      -(shortCurve a b).preΨ (10 : ℤ) *
        (shortCurve a b).preΨ (6 : ℤ) *
          (shortCurve a b).Ψ₂Sq := by
  let W := shortCurve a b
  have phi8 : W.Φ (8 : ℤ) =
      X * W.ΨSq (8 : ℤ) -
        W.preΨ (9 : ℤ) * W.preΨ (7 : ℤ) := by
    simp only [WeierstrassCurve.Φ,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      Int.reduceAdd, Int.reduceSub, _root_.mul_one]
  have phi2 : W.Φ (2 : ℤ) =
      X * W.Ψ₂Sq - W.Ψ₃ := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show Even (2 : ℤ) by decide, ↓reduceIte,
      Int.reduceAdd, Int.reduceSub, WeierstrassCurve.preΨ_one,
      WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, _root_.one_mul,
      _root_.mul_one, one_pow]
  have square8 : W.ΨSq (8 : ℤ) =
      W.preΨ (8 : ℤ) ^ 2 * W.Ψ₂Sq := by
    simp only [WeierstrassCurve.ΨSq,
      show Even (8 : ℤ) by decide, ↓reduceIte]
  have square2 : W.ΨSq (2 : ℤ) = W.Ψ₂Sq := by
    simp only [WeierstrassCurve.ΨSq,
      show Even (2 : ℤ) by decide, ↓reduceIte,
      WeierstrassCurve.preΨ_two, one_pow, _root_.one_mul]
  have ward := SchoofPsi19TenAltWard.ward_ten_six_cross a b
  change W.preΨ (9 : ℤ) * W.preΨ (7 : ℤ) -
      W.Ψ₃ * W.preΨ (8 : ℤ) ^ 2 =
        W.preΨ (10 : ℤ) * W.preΨ (6 : ℤ) at ward
  rw [phi8, phi2, square8, square2]
  linear_combination -W.Ψ₂Sq * ward

end Cryptopals.SchoofPsi19TenAltCross
