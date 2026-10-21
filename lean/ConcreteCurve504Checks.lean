import ConcreteCurve504

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b504_period :
    233970423115425145544350131142039591210 • point504 = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b504_component_nonzero :
    (233970423115425145544350131142039591210 /
      11810604523200031240395593) • point504 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteCurve
