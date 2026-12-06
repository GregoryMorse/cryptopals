import ConcreteChallenge61WholeMath
import ConcreteChallenge61WorkCapJoin

set_option autoImplicit false
set_option Elab.async false

/-! Fixed-source endpoint. The separately audited source-operation components
justify the caps joined in ConcreteChallenge61WorkCapJoin; keeping those
large proof graphs separate is required by the local Lean memory bound. -/
namespace Cryptopals.ConcreteChallenge61ResultReceipt

theorem fixed_result_failure_and_caps :
    ConcreteChallenge61WholeMath.FixedResult ∧
    ConcreteChallenge61WholeMath.FixedBad.card = 0 ∧
    ConcreteChallenge61WorkCapJoin.pythonCap = 2499501610322 ∧
    ConcreteChallenge61WorkCapJoin.csharpCap = 2702503610322 := by
  exact ⟨ConcreteChallenge61WholeMath.fixed_result,
    by rw [ConcreteChallenge61WholeMath.fixed_bad_empty]; rfl,
    ConcreteChallenge61WorkCapJoin.python_cap_exact,
    ConcreteChallenge61WorkCapJoin.csharp_cap_exact⟩

end Cryptopals.ConcreteChallenge61ResultReceipt
