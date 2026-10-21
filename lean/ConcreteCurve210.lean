import ConcreteCurve

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b210_elliptic : (curve 210).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] b210_elliptic

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def point210 : (curve 210).Point := by
  letI : (curve 210).IsElliptic := b210_elliptic
  exact .some 2 78978088910034080760879634580986190534
    ((curve 210).equation_iff_nonsingular.mp
      (((curve 210).equation_iff 2
        78978088910034080760879634580986190534).mpr (by decide +kernel)))

end Cryptopals.ConcreteCurve
