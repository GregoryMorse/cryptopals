import ConcreteCurve210

namespace Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b210_period :
    233970423115425145550826547352470124412 • point210 = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b210_first_component_nonzero :
    (233970423115425145550826547352470124412 /
      39726369581) • point210 ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b210_second_component_nonzero :
    (233970423115425145550826547352470124412 /
      109138087) • point210 ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem b210_third_component_nonzero :
    (233970423115425145550826547352470124412 /
      45361) • point210 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteCurve
