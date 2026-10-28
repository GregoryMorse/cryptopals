import SEAEtaJBasisWork
import SEAEtaJUnitSemantics

set_option autoImplicit false

/-! The priced, separately computed basis entries are the coefficients of
the corresponding powers of the genuine j unit, over any commutative ring
preserved by the actual normalization.  Composite ZMod is included. -/
namespace Cryptopals.SEAEtaJBasisSemantics

open SEASeriesReductionWork SEASeriesStreams SEAEtaJBasisWork
open SEAEtaBinaryPower SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

theorem formal_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (precision degree n : Nat) (positive : 0<precision) (inside : n<precision) :
    f ((entry context precision degree).values.getD n 0)=
      PowerSeries.coeff n ((SEAEtaJUnit.jUnitFormal (R := R))^degree) := by
  have base : agrees precision (stream f (SEAEtaJUnitWork.compute context precision).values)
      (SEAEtaJUnit.jUnitFormal (R := R)) := by
    intro k within
    exact SEAEtaJUnitSemantics.formal_coefficient f context preserves precision k positive within
  have agreement := binary_array_agrees precision degree oneStream
    (stream f (SEAEtaJUnitWork.compute context precision).values) (1 : PowerSeries R)
    (SEAEtaJUnit.jUnitFormal (R := R)) (SEASeriesPowerSemantics.unit_agrees precision) base
  rw [binary_formal_correct,one_mul] at agreement
  have source := congrFun (SEASeriesPowerSemantics.entry_stream f context preserves
    (SEAEtaJUnitWork.compute context precision).values precision degree positive) n
  rw [source_binary_eq_binary] at source
  exact source.trans (agreement n inside)

theorem integer_coefficient (context : Context) (precision degree n : Nat)
    (mode : context.modulus=none) (positive : 0<precision) (inside : n<precision) :
    (entry context precision degree).values.getD n 0=
      PowerSeries.coeff n ((SEAEtaJUnit.jUnitFormal (R := Int))^degree) :=
  formal_coefficient (RingHom.id Int) context (integer_normalization context mode) precision degree n positive inside

theorem modular_coefficient (context : Context) (precision degree n p : Nat)
    (mode : context.modulus=some p) (positive : 0<precision) (inside : n<precision) :
    ((entry context precision degree).values.getD n 0 : ZMod p)=
      PowerSeries.coeff n ((SEAEtaJUnit.jUnitFormal (R := ZMod p))^degree) :=
  formal_coefficient (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) precision degree n positive inside

theorem matrix_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (precision maxDegree degree n : Nat) (positive : 0<precision)
    (reached : degree ≤ maxDegree) (inside : n<precision) :
    f (((compute context precision maxDegree).rows.getD degree []).getD n 0)=
      PowerSeries.coeff n ((SEAEtaJUnit.jUnitFormal (R := R))^degree) := by
  rw [row_entry context precision maxDegree degree reached]
  exact formal_coefficient f context preserves precision degree n positive inside

end Cryptopals.SEAEtaJBasisSemantics
