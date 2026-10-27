import SEASeriesSequentialWork

set_option autoImplicit false

/-! Retained sequential powers agree with formal powers and the existing
finite source recurrence. The identity and ZMod maps discharge their own
normalization laws; no returned coefficient is supplied as a premise. -/
namespace Cryptopals.SEASeriesSequentialSemantics

open SEASeriesReductionWork SEASeriesStreams SEASeriesSequentialWork
open SEAEtaPhase SEAEtaBinaryPower SEAEtaPowerStreams SEAEtaFormalLaurent

variable {R : Type*} [CommRing R]

theorem formal_agrees (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (base : List Int) (precision stages : Nat) :
    agrees precision (stream f (compute context base precision stages).values)
      ((formalPower (stream f base))^stages) := by
  induction stages with
  | zero =>
      simpa only [compute,SEASeriesPowerWork.one,unit_stream,pow_zero] using
        SEASeriesPowerSemantics.unit_agrees (R := R) precision
  | succ i ih =>
      have product := multiply_agrees precision (stream f (compute context base precision i).values) (stream f base)
        ((formalPower (stream f base))^i) (formalPower (stream f base)) ih (stream_formal_agrees f base precision)
      rw [← multiply_stream f context preserves] at product
      simpa only [compute,pow_succ] using product

theorem formal_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (base : List Int) (precision stages n : Nat) (inside : n<precision) :
    f ((compute context base precision stages).values.getD n 0)=
      PowerSeries.coeff n ((formalPower (stream f base))^stages) :=
  formal_agrees f context preserves base precision stages n inside

theorem source_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (base : List Int) (precision stages : Nat) (positive : 0<precision) :
    stream f (compute context base precision stages).values=finitePowerStream (stream f base) precision stages := by
  rw [finite_power_stream_exact]
  funext n
  by_cases inside : n<precision
  · simp only [finitePrefix,inside,ite_true]
    exact (formal_coefficient f context preserves base precision stages n inside).trans
      (power_stream_coefficient (stream f base) stages n).symm
  · have outside : (compute context base precision stages).values.length≤n := by rw [output_length context base precision stages positive]; omega
    simp only [stream,List.getD_eq_default _ _ outside,map_zero,finitePrefix,inside,ite_false]

theorem integer_coefficient (context : Context) (base : List Int) (precision stages n : Nat)
    (mode : context.modulus=none) (inside : n<precision) :
    (compute context base precision stages).values.getD n 0=
      PowerSeries.coeff n ((formalPower (fun k => base.getD k 0))^stages) :=
  formal_coefficient (RingHom.id Int) context (integer_normalization context mode) base precision stages n inside

theorem modular_coefficient (context : Context) (base : List Int) (precision stages n p : Nat)
    (mode : context.modulus=some p) (inside : n<precision) :
    ((compute context base precision stages).values.getD n 0 : ZMod p)=
      PowerSeries.coeff n ((formalPower (fun k => (base.getD k 0 : ZMod p)))^stages) :=
  formal_coefficient (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) base precision stages n inside

theorem binary_agrees (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (base : List Int) (precision exponent : Nat)
    (series : PowerSeries R) (positive : 0<precision) (agreement : agrees precision (stream f base) series) :
    agrees precision (stream f (SEASeriesPowerWork.compute context base precision exponent).values) (series^exponent) := by
  have result := binary_array_agrees precision exponent oneStream (stream f base) (1 : PowerSeries R) series
    (SEASeriesPowerSemantics.unit_agrees precision) agreement
  rw [binary_formal_correct,one_mul] at result
  rw [SEASeriesPowerSemantics.entry_stream f context preserves base precision exponent positive,source_binary_eq_binary]
  exact result

end Cryptopals.SEASeriesSequentialSemantics
