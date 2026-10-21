import SEAAtkinFrobeniusCache
import SchoofTwoPower

set_option autoImplicit false

/-! The Atkin cache starts with the host's binary modular power of the
low-first `X` array. Its value at every fiber root is the first Frobenius
power, using the already proved source-shaped Schoof power loop. -/
namespace Cryptopals.SEAAtkinSourcePower

open Polynomial SchoofTorsionRing SchoofIntBridge

theorem initial_frobenius_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (root : K) (rootOfFiber : aeval root fiber = 0) :
    aeval root (fromCoefficients (castCoefficients p
      (SchoofTwoPower.monicArrayPowerX p modulusLow p))) =
        root ^ Nat.card (ZMod p) := by
  have remainder := SchoofTwoPower.monicArrayPowerX_remainder
    p fiber modulusLow monic lowLength lowDenotation p
  rw [← modByMonic_eq_mod _ monic,
    ← modByMonic_eq_mod _ monic] at remainder
  have evaluated := congrArg (aeval root) remainder
  rw [aeval_modByMonic_eq_self_of_root rootOfFiber,
    aeval_modByMonic_eq_self_of_root rootOfFiber] at evaluated
  simpa only [aeval_X_pow, aeval_X, Nat.card_zmod] using evaluated

end Cryptopals.SEAAtkinSourcePower
