import IntegerNewtonRoot
import Solution5_40

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.IntegerNewtonBroadcast

open ModularArithmetic RSABroadcast

theorem recover_broadcast_newton (n0 n1 n2 message : Nat)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (bound0 : message < n0) (bound1 : message < n1) (bound2 : message < n2) :
    (IntegerNewtonRoot.compute
      (crt n0 n1 n2 (powMod message 3 n0) (powMod message 3 n1) (powMod message 3 n2)) 3).value = message := by
  rw [IntegerNewtonRoot.cube_route_agrees]
  exact recover_broadcast n0 n1 n2 message large0 large1 large2 cop01 cop02 cop12 bound0 bound1 bound2

end Cryptopals.IntegerNewtonBroadcast
