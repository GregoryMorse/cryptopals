import ConcreteCurve

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b504_elliptic : (curve 504).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] b504_elliptic

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def point504 : (curve 504).Point := by
  letI : (curve 504).IsElliptic := b504_elliptic
  exact .some 3 52160521802178376386336841615431862281
    ((curve 504).equation_iff_nonsingular.mp
      (((curve 504).equation_iff 3
        52160521802178376386336841615431862281).mpr (by decide +kernel)))

end Cryptopals.ConcreteCurve
