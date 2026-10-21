import ConcreteCurve

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem base_elliptic : (curve 11279326).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] base_elliptic

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def basePoint : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 2 2290407670937104548847698972459723812
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 2
        2290407670937104548847698972459723812).mpr (by decide +kernel)))

end Cryptopals.ConcreteCurve
