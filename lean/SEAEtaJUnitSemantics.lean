import SEAEtaJUnitWork
import SEAEtaJUnit

set_option autoImplicit false

/-! The complete generated j-unit array refines the existing exact binary
source model and formal quotient. Both concrete integer/modular routes
discharge normalization preservation; their canonical host arrays agree. -/
namespace Cryptopals.SEAEtaJUnitSemantics

open SEAEtaJUnitWork SEASeriesReductionWork SEASeriesStreams
open SEAEtaPhase SEAEtaPowerStreams SEAEtaBinaryPower SEAEtaFormalLaurent

variable {R : Type*} [CommRing R]

theorem map_integer (f : Int→+*R) (value : Int) : f value=(value : R) := by
  simpa only [Int.cast_id] using map_intCast f value

theorem finite_one (precision : Nat) (positive : 0 < precision) :
    finitePrefix (oneStream : Nat→R) precision=oneStream := by
  simpa only [SEASeriesPowerWork.one,unit_stream] using
    prefix_fixed (Int.castRingHom R) (SEASeriesPowerWork.one precision) precision
      (SEASeriesPowerWork.one_length precision positive).le

theorem euler_stream (f : Int→+*R) (precision : Nat) :
    stream f (SEAEtaEulerWork.compute precision).values=
      finitePrefix (fun n => (SEAEtaSourceLoop.whileCell precision n : R)) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [stream,finitePrefix,inside,ite_true,SEAEtaEulerWork.coefficient precision n inside]
    exact map_integer f _
  · have outside : (SEAEtaEulerWork.compute precision).values.length ≤ n := by rw [SEAEtaEulerWork.output_length]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem map_e4 (f : Int→+*R) (precision n : Nat) :
    f (SEAEtaJUnit.sourceE4Cell (R := Int) precision n)=SEAEtaJUnit.sourceE4Cell (R := R) precision n := by
  by_cases zero : n=0
  · simp [SEAEtaJUnit.sourceE4Cell,zero]
  · by_cases inside : n < precision
    · simp only [SEAEtaJUnit.sourceE4Cell,zero,ite_false,inside,ite_true,map_sum]
      apply Finset.sum_congr rfl
      intro divisor _
      by_cases contributes : 0 < divisor ∧ divisor ∣ n <;> simp [contributes]
    · simp [SEAEtaJUnit.sourceE4Cell,zero,inside]

theorem e4_stream (f : Int→+*R) (csharp : Bool) (precision : Nat) :
    stream f (SEAEtaE4Work.compute csharp precision).values=
      finitePrefix (SEAEtaJUnit.sourceE4Cell (R := R) precision) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [stream,finitePrefix,inside,ite_true,SEAEtaE4Work.coefficient csharp precision n inside,
      SEAEtaE4Values.source_cell]
    exact map_e4 f precision n
  · have outside : (SEAEtaE4Work.compute csharp precision).values.length ≤ n := by rw [SEAEtaE4Work.output_length]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem eta24_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision : Nat) (positive : 0 < precision) :
    stream f (eta24 context precision).values=sourceBinaryArray oneStream
      (finitePrefix (fun n => (SEAEtaSourceLoop.whileCell precision n : R)) precision) precision 24 := by
  rw [eta24,SEASeriesPowerSemantics.entry_stream f context preserves _ precision 24 positive,euler_stream]

theorem cube_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision : Nat) (positive : 0 < precision) :
    stream f (cube context precision).values=sourceBinaryArray oneStream
      (finitePrefix (SEAEtaJUnit.sourceE4Cell (R := R) precision) precision) precision 3 := by
  rw [cube,SEASeriesPowerSemantics.entry_stream f context preserves _ precision 3 positive,e4_stream]

theorem inverse_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision : Nat) (positive : 0 < precision) :
    stream f (inverse context precision)=finitePrefix
      (inverseUnitCoefficient (stream f (eta24 context precision).values)) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix,inside,ite_true]
    exact SEASeriesInverseWork.coefficient_exact f context preserves (eta24 context precision).values
      (inverse context precision) precision n positive inside (inverse_accepted context precision positive)
  · have outside : (inverse context precision).length ≤ n := by rw [inverse_length context precision positive]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem source_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision n : Nat)
    (positive : 0 < precision) (inside : n < precision) :
    f ((compute context precision).values.getD n 0)=SEAEtaJUnit.sourceBinaryJUnitCell (R := R) precision n := by
  change stream f (product context precision).values n=_
  rw [product,multiply_stream f context preserves]
  simp only [SEAEtaJUnit.sourceBinaryJUnitCell,finite_one precision positive]
  rw [← cube_stream f context preserves precision positive,← eta24_stream f context preserves precision positive,
    prefix_fixed f (cube context precision).values precision (cube_length context precision positive).le,
    prefix_fixed f (eta24 context precision).values precision (eta24_length context precision positive).le,
    ← inverse_stream f context preserves precision positive]
  simp only [finiteMultiply,finitePrefix,inside,ite_true]

theorem formal_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision n : Nat)
    (positive : 0 < precision) (inside : n < precision) :
    f ((compute context precision).values.getD n 0)=PowerSeries.coeff n (SEAEtaJUnit.jUnitFormal (R := R)) :=
  (source_coefficient f context preserves precision n positive inside).trans
    (SEAEtaJUnit.source_binary_j_unit_correct precision n positive inside)

theorem integer_coefficient (context : Context) (precision n : Nat) (integer : context.modulus=none)
    (positive : 0 < precision) (inside : n < precision) :
    (compute context precision).values.getD n 0=PowerSeries.coeff n (SEAEtaJUnit.jUnitFormal (R := Int)) :=
  formal_coefficient (RingHom.id Int) context (integer_normalization context integer) precision n positive inside

theorem modular_coefficient (context : Context) (precision n p : Nat) (modular : context.modulus=some p)
    (positive : 0 < precision) (inside : n < precision) :
    ((compute context precision).values.getD n 0 : ZMod p)=PowerSeries.coeff n (SEAEtaJUnit.jUnitFormal (R := ZMod p)) :=
  formal_coefficient (Int.castRingHom (ZMod p)) context (modular_normalization context p modular) precision n positive inside

theorem canonical (context : Context) (precision n p : Nat) (modular : context.modulus=some p)
    (inside : n < precision) :
    0 ≤ (compute context precision).values.getD n 0 ∧ (compute context precision).values.getD n 0 < (p : Int) := by
  change 0 ≤ (product context precision).values.getD n 0 ∧ (product context precision).values.getD n 0 < (p : Int)
  rw [product,SEASeriesMultiplyWork.result_coefficient context _ _ precision n inside]
  exact SEASeriesReductionWork.canonical context _ p modular

theorem host_agreement (left right : Context) (precision : Nat) (positive : 0 < precision)
    (same : left.modulus=right.modulus) : (compute left precision).values=(compute right precision).values := by
  apply List.ext_getElem
  · rw [output_length,output_length]
  · intro n hl hr
    have inside : n < precision := by simpa only [output_length] using hl
    have coefficients : (compute left precision).values.getD n 0=(compute right precision).values.getD n 0 := by
      cases mode : left.modulus with
      | none =>
          rw [integer_coefficient left precision n mode positive inside,
            integer_coefficient right precision n (same.symm.trans mode) positive inside]
      | some p =>
          have equal : ((compute left precision).values.getD n 0 : ZMod p)=((compute right precision).values.getD n 0 : ZMod p) := by
            rw [modular_coefficient left precision n p mode positive inside,
              modular_coefficient right precision n p (same.symm.trans mode) positive inside]
          have moduli := (ZMod.intCast_eq_intCast_iff' _ _ p).mp equal
          have leftBounds := canonical left precision n p mode inside
          have rightBounds := canonical right precision n p (same.symm.trans mode) inside
          rwa [Int.emod_eq_of_lt leftBounds.1 leftBounds.2,Int.emod_eq_of_lt rightBounds.1 rightBounds.2] at moduli
    simpa only [List.getD_eq_getElem _ _ hl,List.getD_eq_getElem _ _ hr] using coefficients

end Cryptopals.SEAEtaJUnitSemantics
