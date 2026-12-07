import SEATonelliParameters59
import PrattField
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000

/-! The challenge-66 field is 5 modulo 8, so two is already a quadratic
nonresidue. This removes the enormous generic `p-2` nonresidue search from
the manual point-lift work price. The exact Euler witness is kernel checked. -/
namespace Cryptopals.Fault66PointLiftNonresidue

def field : Nat := 233970423115425145524320034830162017933
instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using PrattField.published_field_prime_literal⟩

theorem field_mod_eight : field % 8 = 5 := by decide

set_option maxHeartbeats 0 in
theorem two_euler_nonresidue :
    (2 : ZMod field) ^ ((field - 1) / 2) = -1 := by
  decide +kernel

theorem one_attempt_finds_nonresidue :
    Cryptopals.SEATonelliParameters59.nonresidueScan field 1 2 = some 2 := by
  simp [Cryptopals.SEATonelliParameters59.nonresidueScan,
    two_euler_nonresidue, show 2 < field from by decide]

end Cryptopals.Fault66PointLiftNonresidue
