import Mathlib.Data.Nat.Basic

set_option autoImplicit false

/-! Small numerical join of separately audited Challenge 61 source-operation
components. Importing every large component proof together exhausted even
4 GiB; the exact-name audits remain the proof boundary for each component.
This file checks the cap arithmetic without re-expanding their proof terms. -/
namespace Cryptopals.ConcreteChallenge61WorkCapJoin

def commonCap : Nat :=
  3766000000 + 1068000000000 + 2324916 + 5578598004 +
  3243322548 + 153964854 + 20000000 + 9737400000 + 3000000000

theorem common_cap_exact : commonCap = 1093501610322 := by
  decide

def pythonCap : Nat := 1400000000000 + 6000000000 + commonCap
def csharpCap : Nat :=
  1600000000000 + 9001000000 + 1000000 + commonCap

theorem python_cap_exact : pythonCap = 2499501610322 := by
  rw [pythonCap, common_cap_exact]

theorem csharp_cap_exact : csharpCap = 2702503610322 := by
  rw [csharpCap, common_cap_exact]

end Cryptopals.ConcreteChallenge61WorkCapJoin
