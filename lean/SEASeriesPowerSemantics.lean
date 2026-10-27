import SEASeriesPowerWork
import SEASeriesStreams

set_option autoImplicit false

/-! Whole binary-loop erasure to the existing formal-power-series power,
for both actual normalization routes. No successful execution transcript
or already-computed output coefficient is a premise. -/
namespace Cryptopals.SEASeriesPowerSemantics

open SEASeriesReductionWork SEASeriesStreams SEASeriesPowerWork
open SEAEtaPhase SEAEtaBinaryPower SEAEtaFormalLaurent SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

theorem update_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value)
    (result base : List Int) (precision exponent : Nat) (length : result.length=precision) :
    stream f (update context result base precision exponent).values=
      if exponent%2=1 then finiteMultiply (stream f result) (stream f base) precision
        else finitePrefix (stream f result) precision := by
  unfold update
  split
  · exact multiply_stream f context preserves result base precision
  · exact (prefix_fixed f result precision length.le).symm

theorem run_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value)
    (precision exponent : Nat) (result base : List Int) (length : result.length=precision) :
    stream f (run context precision exponent result base).values=
      sourceBinaryArray (stream f result) (stream f base) precision exponent := by
  induction exponent using Nat.strong_induction_on generalizing result base with
  | h exponent ih =>
      cases exponent with
      | zero => simpa only [run,sourceBinaryArray] using (prefix_fixed f result precision length.le).symm
      | succ n =>
          have first := update_stream f context preserves result base precision (n+1) length
          have square := multiply_stream f context preserves base base precision
          have later := ih ((n+1)/2) (by omega)
            (update context result base precision (n+1)).values
            (SEASeriesMultiplyWork.multiply context base base precision).values
            (update_length context result base precision (n+1) length)
          rw [run,sourceBinaryArray]
          dsimp only
          by_cases halt : (n+1)/2=0
          · rw [ite_eq_left halt,ite_eq_left halt]
            exact first
          · rw [ite_eq_right halt,ite_eq_right halt]
            dsimp only
            rw [later,first,square]

theorem entry_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value)
    (base : List Int) (precision exponent : Nat) (positive : 0<precision) :
    stream f (compute context base precision exponent).values=
      sourceBinaryArray oneStream (stream f base) precision exponent := by
  have same := run_stream f context preserves precision exponent (one precision) base (one_length precision positive)
  simpa only [compute,one,unit_stream] using same

theorem unit_agrees (precision : Nat) : agrees precision (oneStream : Nat→R) (1 : PowerSeries R) := by
  intro n _
  simp only [oneStream,PowerSeries.coeff_one]

theorem formal_power_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value)
    (base : List Int) (precision exponent n : Nat) (positive : 0<precision) (inside : n<precision) :
    f ((compute context base precision exponent).values.getD n 0)=
      PowerSeries.coeff n ((formalPower (stream f base))^exponent) := by
  have agreement := binary_array_agrees precision exponent oneStream (stream f base)
    (1 : PowerSeries R) (formalPower (stream f base)) (unit_agrees precision) (stream_formal_agrees f base precision)
  rw [binary_formal_correct,one_mul] at agreement
  have same := congrFun (entry_stream f context preserves base precision exponent positive) n
  rw [source_binary_eq_binary] at same
  exact same.trans (agreement n inside)

theorem integer_power_coefficient (context : Context) (mode : context.modulus=none)
    (base : List Int) (precision exponent n : Nat) (positive : 0<precision) (inside : n<precision) :
    (compute context base precision exponent).values.getD n 0=
      PowerSeries.coeff n ((formalPower (fun i => base.getD i 0))^exponent) := by
  exact formal_power_coefficient (RingHom.id Int) context (integer_normalization context mode) base precision exponent n positive inside

theorem modular_power_coefficient (context : Context) (p : Nat) (mode : context.modulus=some p)
    (base : List Int) (precision exponent n : Nat) (positive : 0<precision) (inside : n<precision) :
    ((compute context base precision exponent).values.getD n 0 : ZMod p)=
      PowerSeries.coeff n ((formalPower (fun i => (base.getD i 0 : ZMod p)))^exponent) := by
  exact formal_power_coefficient (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) base precision exponent n positive inside

end Cryptopals.SEASeriesPowerSemantics
