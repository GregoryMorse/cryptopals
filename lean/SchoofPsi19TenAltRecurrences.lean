import SchoofTorsionRing

/-! Small recurrence identities needed by the tenth-coordinate path. -/
namespace Cryptopals.SchoofPsi19TenAltRecurrences

open Cryptopals.SchoofTorsionRing

theorem psi5
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (5 : ℤ) =
      (shortCurve a b).preΨ₄ * (4 * cubic a b) ^ 2 -
        (shortCurve a b).Ψ₃ ^ 3 := by
  have h := shortCurve_prePsi_odd_host a b 2
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    show Even (2 : ℤ) by decide, ↓reduceIte,
    WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
    one_pow, _root_.one_mul, _root_.mul_one] using h

theorem psi6
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (6 : ℤ) =
      (shortCurve a b).Ψ₃ *
        ((shortCurve a b).preΨ (5 : ℤ) -
          (shortCurve a b).preΨ₄ ^ 2) := by
  have h := shortCurve_prePsi_even_host a b 3
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
    one_pow, _root_.one_mul] using h

theorem psi7
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (7 : ℤ) =
      (shortCurve a b).preΨ (5 : ℤ) *
        (shortCurve a b).Ψ₃ ^ 3 -
      (shortCurve a b).preΨ₄ ^ 3 * (4 * cubic a b) ^ 2 := by
  have h := shortCurve_prePsi_odd_host a b 3
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    show ¬Even (3 : ℤ) by decide, ↓reduceIte,
    WeierstrassCurve.preΨ_two, WeierstrassCurve.preΨ_three,
    WeierstrassCurve.preΨ_four, _root_.one_mul,
    _root_.mul_one] using h

theorem psi8
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (8 : ℤ) =
      (shortCurve a b).preΨ₄ *
        ((shortCurve a b).Ψ₃ ^ 2 *
          (shortCurve a b).preΨ (6 : ℤ) -
          (shortCurve a b).preΨ (5 : ℤ) ^ 2) := by
  have h := shortCurve_prePsi_even_host a b 4
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    WeierstrassCurve.preΨ_two, WeierstrassCurve.preΨ_three,
    WeierstrassCurve.preΨ_four, _root_.one_mul] using h

theorem psi9
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (9 : ℤ) =
      (shortCurve a b).preΨ (6 : ℤ) *
        (shortCurve a b).preΨ₄ ^ 3 * (4 * cubic a b) ^ 2 -
      (shortCurve a b).Ψ₃ *
        (shortCurve a b).preΨ (5 : ℤ) ^ 3 := by
  have h := shortCurve_prePsi_odd_host a b 4
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    show Even (4 : ℤ) by decide, ↓reduceIte,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
    _root_.mul_one] using h

theorem psi10
    {R : Type*} [CommRing R] (a b : R) :
    (shortCurve a b).preΨ (10 : ℤ) =
      (shortCurve a b).preΨ (5 : ℤ) *
        ((shortCurve a b).preΨ₄ ^ 2 *
          (shortCurve a b).preΨ (7 : ℤ) -
          (shortCurve a b).Ψ₃ *
            (shortCurve a b).preΨ (6 : ℤ) ^ 2) := by
  have h := shortCurve_prePsi_even_host a b 5
  simpa only [Int.reduceMul, Int.reduceAdd, Int.reduceSub,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four] using h

end Cryptopals.SchoofPsi19TenAltRecurrences
