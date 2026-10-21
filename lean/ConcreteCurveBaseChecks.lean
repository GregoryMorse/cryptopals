import ConcreteCurveBase

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem base_eight_nonzero : (8 : Nat) • basePoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem base_period :
    233970423115425145498902418297807005944 • basePoint = 0 := by
  decide +kernel

end Cryptopals.ConcreteCurve
