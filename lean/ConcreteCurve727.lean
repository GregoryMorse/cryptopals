import ConcreteCurve

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b727_elliptic : (curve 727).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] b727_elliptic

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def point727 : (curve 727).Point := by
  letI : (curve 727).IsElliptic := b727_elliptic
  exact .some 2 25662824284872946646110201815755780535
    ((curve 727).equation_iff_nonsingular.mp
      (((curve 727).equation_iff 2
        25662824284872946646110201815755780535).mpr (by decide +kernel)))

end Cryptopals.ConcreteCurve
