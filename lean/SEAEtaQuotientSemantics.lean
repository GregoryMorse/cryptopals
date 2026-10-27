import SEAEtaQuotientWork
import SEASeriesSequentialSemantics
import SEAEtaJUnitSemantics
import SEAEtaCoefficientNaturality59

set_option autoImplicit false

/-! The priced quotient and reciprocal are the actual finite source
arrays and formal eta powers. Integer and modular normalization premises
are proved by their concrete coefficient maps. -/
namespace Cryptopals.SEAEtaQuotientSemantics

open SEASeriesReductionWork SEASeriesStreams SEAEtaQuotientBounds
open SEAEtaPhase SEAEtaFormalLaurent SEAEtaFormalUnit SEAEtaBinaryPower

variable {R : Type*} [CommRing R]

theorem eta_stream (f : Int→+*R) (ell precision : Nat) :
    stream f (eta ell precision)=finitePrefix (fun n => (SEAEtaSourceLoop.whileCell (ell*precision) n : R)) (ell*precision) :=
  SEAEtaJUnitSemantics.euler_stream f _

theorem substituted_stream (f : Int→+*R) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    stream f (substituted ell precision)=finitePrefix (SEAEtaSubstitution.sourceSubstitute (R := R) (ell*precision) ell) (ell*precision) := by
  funext n
  by_cases inside : n<ell*precision
  · have input := SEAEtaSubstituteWork.source_eta_coefficient (R := Int) (eta ell precision) ell (ell*precision) n
      (Nat.mul_pos he hp) he inside (fun k hk => SEAEtaEulerWork.coefficient _ k hk)
    have exactInput : (substituted ell precision).getD n 0=SEAEtaSubstitution.sourceSubstitute (R := Int) (ell*precision) ell n := by
      have source := SEAEtaSubstitution.source_substitute_correct (R := Int) (ell*precision) ell n
        (Nat.mul_pos he hp) he inside
      have formalInput : (substituted ell precision).getD n 0=PowerSeries.coeff n
          (PowerSeries.subst (PowerSeries.X^ell) (PowerSeries.pentagonalSeries Int)) := by
        simpa only [Int.cast_id,substituted] using input
      exact formalInput.trans source.symm
    simp only [stream,finitePrefix,inside,ite_true,exactInput]
    exact SEAEtaCoefficientNaturality59.source_substitute_map f _ _ _
  · have outside : (substituted ell precision).length≤n := by rw [substituted_length]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem inverse_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    stream f (inverse context ell precision)=finitePrefix (inverseUnitCoefficient (stream f (substituted ell precision))) (ell*precision) := by
  funext n
  by_cases inside : n<ell*precision
  · simp only [finitePrefix,inside,ite_true]
    exact SEASeriesInverseWork.coefficient_exact f context preserves _ _ _ n (Nat.mul_pos he hp) inside
      (inverse_accepted context ell precision he hp)
  · have outside : (inverse context ell precision).length≤n := by rw [inverse_length context ell precision he hp]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem quotient_source_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell precision n : Nat)
    (he : 0<ell) (hp : 0<precision) (inside : n<ell*precision) :
    f ((quotient context ell precision).values.getD n 0)=sourceQuotientCell (R := R) (ell*precision) ell n := by
  change stream f (quotient context ell precision).values n=_
  rw [quotient,multiply_stream f context preserves,eta_stream,inverse_stream f context preserves ell precision he hp,
    substituted_stream f ell precision he hp]
  simp only [finiteMultiply,finitePrefix,inside,ite_true,sourceQuotientCell]

theorem quotient_formal_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell precision n : Nat)
    (he : 0<ell) (hp : 0<precision) (inside : n<ell*precision) :
    f ((quotient context ell precision).values.getD n 0)=PowerSeries.coeff n (formalQuotient (R := R) ell) :=
  (quotient_source_coefficient f context preserves ell precision n he hp inside).trans
    (source_quotient_cell_correct _ ell n (Nat.mul_pos he hp) he inside)

theorem unit_agrees (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision : Nat)
    (he : 0<ell) (hp : 0<precision) :
    agrees (ell*precision) (stream f (unit context ell s precision).values) ((formalQuotient (R := R) ell)^(2*s)) :=
  SEASeriesSequentialSemantics.binary_agrees f context preserves _ _ _ _ (Nat.mul_pos he hp)
    (fun n inside => quotient_formal_coefficient f context preserves ell precision n he hp inside)

theorem unit_source_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision : Nat)
    (he : 0<ell) (hp : 0<precision) :
    stream f (unit context ell s precision).values=finitePrefix (sourceUnitCell (R := R) (ell*precision) ell s) (ell*precision) := by
  funext n
  by_cases inside : n<ell*precision
  · simp only [finitePrefix,inside,ite_true]
    exact (unit_agrees f context preserves ell s precision he hp n inside).trans
      (source_unit_cell_correct _ ell s n (Nat.mul_pos he hp) he inside).symm
  · have outside : (unit context ell s precision).values.length≤n := by rw [unit_length context ell s precision he hp]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem retained_coefficient (context : Context) (ell s precision n : Nat)
    (he : 0<ell) (hp : 0<precision) (inside : n<precision) :
    (retained context ell s precision).getD n 0=(unit context ell s precision).values.getD n 0 := by
  have hret : n<(retained context ell s precision).length := by rw [retained_length context ell s precision he hp]; exact inside
  have hunit : n<(unit context ell s precision).values.length := by
    rw [unit_length context ell s precision he hp]
    exact inside.trans_le (Nat.le_mul_of_pos_left precision he)
  rw [List.getD_eq_getElem _ _ hret,List.getD_eq_getElem _ _ hunit]
  simp only [retained,List.getElem_take]

theorem retained_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision : Nat)
    (he : 0<ell) (hp : 0<precision) :
    stream f (retained context ell s precision)=finitePrefix (sourceUnitCell (R := R) (ell*precision) ell s) precision := by
  funext n
  by_cases inside : n<precision
  · have expandedInside := inside.trans_le (Nat.le_mul_of_pos_left precision he)
    have same := congrFun (unit_source_stream f context preserves ell s precision he hp) n
    simpa only [stream,retained_coefficient context ell s precision n he hp inside,finitePrefix,inside,expandedInside,ite_true] using same
  · have outside : (retained context ell s precision).length≤n := by rw [retained_length context ell s precision he hp]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem reciprocal_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision : Nat)
    (he : 0<ell) (hp : 0<precision) :
    stream f (reciprocal context ell s precision)=finitePrefix
      (inverseUnitCoefficient (finitePrefix (sourceUnitCell (R := R) (ell*precision) ell s) precision)) precision := by
  funext n
  by_cases inside : n<precision
  · have same := SEASeriesInverseWork.coefficient_exact f context preserves (retained context ell s precision)
      (reciprocal context ell s precision) precision n hp inside (reciprocal_accepted context ell s precision he hp)
    rw [retained_stream f context preserves ell s precision he hp] at same
    simpa only [finitePrefix,inside,ite_true] using same
  · have outside : (reciprocal context ell s precision).length≤n := by rw [reciprocal_length context ell s precision he hp]; omega
    simp only [stream,finitePrefix,inside,ite_false,List.getD_eq_default _ _ outside,map_zero]

theorem integer_unit_coefficient (context : Context) (ell s precision n : Nat)
    (mode : context.modulus=none) (he : 0<ell) (hp : 0<precision) (inside : n<ell*precision) :
    (unit context ell s precision).values.getD n 0=PowerSeries.coeff n ((formalQuotient (R := Int) ell)^(2*s)) :=
  unit_agrees (RingHom.id Int) context (integer_normalization context mode) ell s precision he hp n inside

theorem modular_unit_coefficient (context : Context) (ell s precision n p : Nat)
    (mode : context.modulus=some p) (he : 0<ell) (hp : 0<precision) (inside : n<ell*precision) :
    ((unit context ell s precision).values.getD n 0 : ZMod p)=PowerSeries.coeff n ((formalQuotient (R := ZMod p) ell)^(2*s)) :=
  unit_agrees (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell s precision he hp n inside

end Cryptopals.SEAEtaQuotientSemantics
