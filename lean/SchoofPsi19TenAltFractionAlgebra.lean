import SchoofPsi19TenAltXFactor

/-! The only remaining X arithmetic is a reduced identity. Given that
identity, the compact projective coordinates cancel to Φ₁₀/ΨSq₁₀. -/
namespace Cryptopals.SchoofPsi19TenAltFractionAlgebra

theorem factored_core_implies_reduced
    {R : Type*} [CommRing R]
    (s q u d l t6 t10 phi : R)
    (slope : d = t6 * l)
    (core :
      s * l ^ 2 + s * t10 ^ 3 * t6 -
        2 * (u * q) * t10 ^ 2 = phi * q) :
    s * d ^ 2 + s * (t10 * t6) ^ 3 -
      2 * (u * q) * (t10 * t6) ^ 2 =
        phi * t6 ^ 2 * q := by
  rw [slope]
  linear_combination t6 ^ 2 * core

theorem factored_x_implies_classical_fraction
    {K : Type*} [Field K]
    (s q e u b d t6 t10 phi y : K)
    (square2 : s = (2 * y) ^ 2)
    (square8 : q = e ^ 2 * s)
    (reduced :
      s * (d - b * e ^ 3) ^ 2 +
        s * (t10 * t6) ^ 3 -
          2 * (u * q) * (t10 * t6) ^ 2 =
        phi * t6 ^ 2 * q)
    (s_nonzero : s ≠ 0) (q_nonzero : q ≠ 0)
    (t6_nonzero : t6 ≠ 0) (t10_nonzero : t10 ≠ 0) :
    let sourceX := s ^ 2 *
      (s * (d - b * e ^ 3) ^ 2 +
        s * (t10 * t6) ^ 3 -
          2 * (u * q) * (t10 * t6) ^ 2)
    let sourceZ := -(t10 * t6 * s) * (2 * y) * (2 * e * y)
    sourceX / sourceZ ^ 2 = phi / (t10 ^ 2 * s) := by
  let sourceX := s ^ 2 *
    (s * (d - b * e ^ 3) ^ 2 +
      s * (t10 * t6) ^ 3 -
        2 * (u * q) * (t10 * t6) ^ 2)
  let sourceZ := -(t10 * t6 * s) * (2 * y) * (2 * e * y)
  let factor := t6 ^ 2 * s ^ 2 * q
  have xEq : sourceX = phi * factor := by
    dsimp [sourceX, factor]
    rw [reduced]
    ring
  have zEq : sourceZ ^ 2 = (t10 ^ 2 * s) * factor := by
    dsimp [sourceZ, factor]
    rw [square8, square2]
    ring
  have factor_nonzero : factor ≠ 0 := by
    dsimp [factor]
    exact mul_ne_zero
      (mul_ne_zero (pow_ne_zero 2 t6_nonzero)
        (pow_ne_zero 2 s_nonzero)) q_nonzero
  have denominator_nonzero : t10 ^ 2 * s ≠ 0 :=
    mul_ne_zero (pow_ne_zero 2 t10_nonzero) s_nonzero
  change sourceX / sourceZ ^ 2 = phi / (t10 ^ 2 * s)
  rw [xEq, zEq]
  field_simp

theorem reduced_identity_implies_classical_fraction
    {K : Type*} [Field K]
    (s q e u v b d t6 t10 phi y : K)
    (cross : v * s - u * q = -(t10 * t6 * s))
    (square2 : s = (2 * y) ^ 2)
    (square8 : q = e ^ 2 * s)
    (reduced :
      s * (d - b * e ^ 3) ^ 2 +
        s * (t10 * t6) ^ 3 -
          2 * (u * q) * (t10 * t6) ^ 2 =
        phi * t6 ^ 2 * q)
    (s_nonzero : s ≠ 0) (q_nonzero : q ≠ 0)
    (t6_nonzero : t6 ≠ 0) (t10_nonzero : t10 ≠ 0) :
    let sourceX :=
      s ^ 3 * (d - b * e ^ 3) ^ 2 -
        (v * s - u * q) ^ 3 -
          2 * (u * q) * (v * s - u * q) ^ 2
    let sourceZ := -(t10 * t6 * s) * (2 * y) * (2 * e * y)
    sourceX / sourceZ ^ 2 = phi / (t10 ^ 2 * s) := by
  let sourceX :=
    s ^ 3 * (d - b * e ^ 3) ^ 2 -
      (v * s - u * q) ^ 3 -
        2 * (u * q) * (v * s - u * q) ^ 2
  let sourceZ := -(t10 * t6 * s) * (2 * y) * (2 * e * y)
  let factor := t6 ^ 2 * s ^ 2 * q
  have xEq : sourceX = phi * factor := by
    calc
      sourceX = s ^ 2 *
          (s * (d - b * e ^ 3) ^ 2 +
            s * (t10 * t6) ^ 3 -
              2 * (u * q) * (t10 * t6) ^ 2) :=
        Cryptopals.SchoofPsi19TenAltXFactor.universal_x_factor
          s q e u v b d t6 t10 cross
      _ = phi * factor := by rw [reduced]; dsimp [factor]; ring
  have zEq : sourceZ ^ 2 = (t10 ^ 2 * s) * factor := by
    dsimp [sourceZ, factor]
    rw [square8, square2]
    ring
  have factor_nonzero : factor ≠ 0 := by
    dsimp [factor]
    exact mul_ne_zero
      (mul_ne_zero (pow_ne_zero 2 t6_nonzero)
        (pow_ne_zero 2 s_nonzero)) q_nonzero
  have denominator_nonzero : t10 ^ 2 * s ≠ 0 :=
    mul_ne_zero (pow_ne_zero 2 t10_nonzero) s_nonzero
  change sourceX / sourceZ ^ 2 = phi / (t10 ^ 2 * s)
  rw [xEq, zEq]
  field_simp

end Cryptopals.SchoofPsi19TenAltFractionAlgebra
