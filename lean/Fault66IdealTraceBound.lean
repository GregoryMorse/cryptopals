import Solution8_66
import Fault66IdealPerPointNumerics
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The coefficient trace in the existing challenge-66 Lean model performs
at most one doubling and one conditional addition per scalar bit below the
leading one. This bounds the number of required clear outcomes in an ideal
random-fault argument. It does not assert pairwise distinctness or
independence of the SHA inputs. -/
namespace Cryptopals.Fault66IdealTraceBound

private def step (scalar : Nat) (state : Nat × List (Nat × Nat))
    (index : Nat) : Nat × List (Nat × Nat) :=
  let coefficient := state.1
  let bit := scalar.testBit index
  (if bit then 2 * coefficient + 1 else 2 * coefficient,
    state.2 ++ Cryptopals.FaultOracle.traceStep coefficient bit)

theorem trace_step_length_le_two (coefficient : Nat) (bit : Bool) :
    (Cryptopals.FaultOracle.traceStep coefficient bit).length ≤ 2 := by
  cases bit <;> simp [Cryptopals.FaultOracle.traceStep]

private theorem step_length_le (scalar : Nat)
    (state : Nat × List (Nat × Nat)) (index : Nat) :
    (step scalar state index).2.length ≤ state.2.length + 2 := by
  have h := trace_step_length_le_two state.1 (scalar.testBit index)
  simp only [step, List.length_append]
  omega

private theorem fold_length_le (scalar : Nat)
    (indices : List Nat) (state : Nat × List (Nat × Nat)) :
    (indices.foldl (step scalar) state).2.length ≤
      state.2.length + 2 * indices.length := by
  induction indices generalizing state with
  | nil => simp
  | cons index rest ih =>
      have one := step_length_le scalar state index
      have later := ih (step scalar state index)
      simp only [List.foldl_cons, List.length_cons, Nat.mul_succ] at *
      omega

theorem victim_trace_length_le (scalar bits : Nat) :
    (Cryptopals.FaultOracle.trace scalar bits).length ≤ 2 * (bits - 1) := by
  have h := fold_length_le scalar
    (List.range (bits - 1)).reverse (1, [])
  simpa [Cryptopals.FaultOracle.trace, step,
    List.length_reverse, List.length_range,
    List.length_nil, Nat.zero_add] using h

theorem full_width_safe_envelope (scalar extraClear : Nat)
    (extra : extraClear ≤ 4) :
    (Cryptopals.FaultOracle.trace scalar 125).length + extraClear ≤ 264 := by
  have victim := victim_trace_length_le scalar 125
  omega

theorem conditional_ideal_per_point_threshold (scalar safe extraClear : Nat)
    (extra : extraClear ≤ 4)
    (safeBound : safe ≤
      (Cryptopals.FaultOracle.trace scalar 125).length + extraClear) :
    Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass safe ≤
      4096 * Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass safe := by
  exact Cryptopals.Fault66IdealPerPointNumerics.ideal_fraction_at_least_one_in_4096
    safe (safeBound.trans (full_width_safe_envelope scalar extraClear extra))

end Cryptopals.Fault66IdealTraceBound
