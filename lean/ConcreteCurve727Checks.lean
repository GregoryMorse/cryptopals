import ConcreteCurve727

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b727_period :
    233970423115425145545378039958152057148 • point727 = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b727_first_component_nonzero :
    (233970423115425145545378039958152057148 /
      663413139201923717) • point727 ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b727_second_component_nonzero :
    (233970423115425145545378039958152057148 /
      13799) • point727 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteCurve
