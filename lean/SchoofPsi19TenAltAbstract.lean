import SchoofTorsionRing

/-! A factored Ward relation for the small recurrence terms. -/
namespace Cryptopals.SchoofPsi19TenAltAbstract

set_option maxHeartbeats 0

theorem ward_cross
    {R : Type*} [CommRing R] (f c d p5 p6 p7 p8 p9 p10 : R)
    (h5 : p5 = d * f - c ^ 3)
    (h6 : p6 = c * (p5 - d ^ 2))
    (h7 : p7 = p5 * c ^ 3 - d ^ 3 * f)
    (h8 : p8 = d * (c ^ 2 * p6 - p5 ^ 2))
    (h9 : p9 = p6 * d ^ 3 * f - c * p5 ^ 3)
    (h10 : p10 = p5 * (d ^ 2 * p7 - c * p6 ^ 2)) :
    p9 * p7 - c * p8 ^ 2 = p10 * p6 := by
  have t : d * f = p5 + c ^ 3 := by
    linear_combination -h5
  have h7' : p7 = c ^ 2 * p6 - d ^ 2 * p5 := by
    rw [h7]
    linear_combination -d ^ 2 * t - c ^ 2 * h6
  have h9' : p9 = p6 * d ^ 2 * (p5 + c ^ 3) - c * p5 ^ 3 := by
    rw [h9]
    linear_combination p6 * d ^ 2 * t
  apply sub_eq_zero.mp
  rw [h10, h9', h8, h7']
  calc
    (p6 * d ^ 2 * (p5 + c ^ 3) - c * p5 ^ 3) *
          (c ^ 2 * p6 - d ^ 2 * p5) -
        c * (d * (c ^ 2 * p6 - p5 ^ 2)) ^ 2 -
        p5 * (d ^ 2 * (c ^ 2 * p6 - d ^ 2 * p5) -
          c * p6 ^ 2) * p6 =
      -c * p5 * p6 *
        (c * (p5 - d ^ 2) - p6) *
        (c * (p5 - d ^ 2) + p6) := by ring
    _ = 0 := by rw [show c * (p5 - d ^ 2) - p6 = 0 by
      linear_combination -h6]; ring

end Cryptopals.SchoofPsi19TenAltAbstract
