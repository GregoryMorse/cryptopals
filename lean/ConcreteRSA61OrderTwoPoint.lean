import ConcreteChallenge60Base

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option maxHeartbeats 0

/-! C# Challenge 61's extra point-construction check. At x = 178 the
integer cubic is exactly zero, so both the platform and manual root
implementations return y = 0 in their pre-search branch. -/
namespace Cryptopals.ConcreteRSA61OrderTwoPoint

open ConcreteCurve

abbrev Point := (curve 11279326).Point

theorem integer_rhs_zero :
    (178 : Int) ^ 3 - 95051 * 178 + 11279326 = 0 := by
  norm_num

def point : Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 178 0
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 178 0).mpr
        (by decide +kernel)))

theorem point_nonzero : point ≠ 0 := by decide

theorem point_neg_self : -point = point := by
  rfl

theorem point_doubles_to_zero : point + point = 0 := by
  calc
    point + point = -point + point := by rw [point_neg_self]
    _ = 0 := neg_add_cancel point

end Cryptopals.ConcreteRSA61OrderTwoPoint
