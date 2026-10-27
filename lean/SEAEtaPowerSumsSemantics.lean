import SEAEtaPowerSumsWork
import SEAEtaQuotientSemantics
import SEAEtaFiniteHostLoop

set_option autoImplicit false

/-! Every priced weighted row is the existing integral formal power-sum
cell. Both concrete host maps discharge normalization, and canonical
integer arrays agree across Python and C# over composite moduli too. -/
namespace Cryptopals.SEAEtaPowerSumsSemantics

open SEASeriesReductionWork SEASeriesStreams SEAEtaQuotientBounds
open SEAEtaPowerSumsLoop SEAEtaPhase SEAEtaFormalUnit SEAEtaBinaryPower SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

theorem first_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision stage : Nat)
    (he : 0<ell) (hp : 0<precision) :
    stream f (first context (unit context ell s precision).values ell precision stage).values=
      finitePowerStream (sourceUnitCell (R := R) (ell*precision) ell s) (ell*precision) stage := by
  rw [first,SEASeriesSequentialSemantics.source_stream f context preserves _ _ stage (Nat.mul_pos he hp),
    SEAEtaQuotientSemantics.unit_source_stream f context preserves ell s precision he hp]
  exact finite_power_congr _ _ _ stage (prefix_idempotent _ _)

theorem second_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s precision stage : Nat)
    (he : 0<ell) (hp : 0<precision) :
    stream f (second context (reciprocal context ell s precision) precision stage).values=
      finitePowerStream (inverseUnitCoefficient (finitePrefix (sourceUnitCell (R := R) (ell*precision) ell s) precision)) precision stage := by
  rw [second,SEASeriesSequentialSemantics.source_stream f context preserves _ _ stage hp,
    SEAEtaQuotientSemantics.reciprocal_stream f context preserves ell s precision he hp]
  exact finite_power_congr _ _ _ stage (prefix_idempotent _ _)

theorem scalar_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s stage : Nat) :
    f (SEAEtaWeightedBounds.scalar context ell s stage)=(ell : R)^(s*stage) := by
  have same := SEASeriesPowerSemantics.formal_power_coefficient f context preserves [(ell : Int)] 1 (s*stage) 0 (by decide) (by decide)
  rw [PowerSeries.coeff_zero_eq_constantCoeff_apply,map_pow,← PowerSeries.coeff_zero_eq_constantCoeff_apply,
    SEAEtaFormalLaurent.formalPower,PowerSeries.coeff_mk] at same
  simpa only [SEAEtaWeightedBounds.scalar,SEAEtaWeightedBounds.scalarReport,stream,List.getD_cons_zero,map_natCast] using same

theorem row_source_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (ell s v precision stage n : Nat)
    (he : 0<ell) (hp : 0<precision) (inside : n<precision) :
    f ((row context (unit context ell s precision).values (reciprocal context ell s precision) ell s v precision stage).values.getD n 0)=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell s v stage precision n := by
  have ordinary := congrFun (first_stream f context preserves ell s precision stage he hp) (sourceIndex ell v stage n)
  have exceptional := congrFun (second_stream f context preserves ell s precision stage he hp) (n-(stage*v+stage*v/ell))
  change f ((SEAEtaWeightedWork.compute context ell s v stage precision _ _).values.getD n 0)=_
  rw [SEAEtaWeightedWork.coefficient context ell s v stage precision n _ _ inside,preserves]
  simp only [SEAEtaWeightedBounds.raw,SEAEtaWeightedBounds.ordinary,SEAEtaWeightedBounds.exceptional,map_add]
  by_cases guard : SEAEtaWeightedBounds.entered ell v stage n
  · have sourceGuard : stage*v+stage*v/ell≤n := by
      simpa only [SEAEtaWeightedBounds.entered,SEAEtaWeightedBounds.weight,Nat.add_comm] using guard
    simp only [guard,ite_true,map_mul,map_natCast,scalar_coefficient f context preserves,
      SEAEtaFiniteHostLoop.finiteTargetCell,sourceGuard]
    simpa only [stream,SEAEtaWeightedBounds.source,sourceIndex,SEAEtaWeightedBounds.tailIndex,
      SEAEtaWeightedBounds.weight,Nat.add_comm] using congrArg₂
        (fun a b => (ell : R)*a+(ell : R)^(s*stage)*b) ordinary exceptional
  · have sourceGuard : ¬stage*v+stage*v/ell≤n := by
      simpa only [SEAEtaWeightedBounds.entered,SEAEtaWeightedBounds.weight,Nat.add_comm] using guard
    simp only [guard,ite_false,map_zero,add_zero,map_mul,map_natCast,SEAEtaFiniteHostLoop.finiteTargetCell,sourceGuard]
    simpa only [stream,SEAEtaWeightedBounds.source,sourceIndex] using congrArg (fun a => (ell : R)*a) ordinary

theorem integer_row_coefficient (context : Context) (ell s v precision stage n : Nat)
    (mode : context.modulus=none) (he : 0<ell) (hp : 0<precision) (inside : n<precision) :
    (row context (unit context ell s precision).values (reciprocal context ell s precision) ell s v precision stage).values.getD n 0=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := Int) ell s v stage precision n :=
  row_source_coefficient (RingHom.id Int) context (integer_normalization context mode) ell s v precision stage n he hp inside

theorem modular_row_coefficient (context : Context) (ell s v precision stage n p : Nat)
    (mode : context.modulus=some p) (he : 0<ell) (hp : 0<precision) (inside : n<precision) :
    ((row context (unit context ell s precision).values (reciprocal context ell s precision) ell s v precision stage).values.getD n 0 : ZMod p)=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := ZMod p) ell s v stage precision n :=
  row_source_coefficient (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell s v precision stage n he hp inside

theorem row_canonical (context : Context) (ell s v precision stage n p : Nat)
    (mode : context.modulus=some p) (inside : n<precision) :
    let value := (row context (unit context ell s precision).values (reciprocal context ell s precision) ell s v precision stage).values.getD n 0
    0≤value ∧ value<(p : Int) := by
  dsimp only [row]
  rw [SEAEtaWeightedWork.coefficient context ell s v stage precision n _ _ inside]
  exact canonical context _ p mode

theorem row_host_agreement (left right : Context) (ell s v precision stage : Nat)
    (same : left.modulus=right.modulus) (he : 0<ell) (hp : 0<precision) :
    (row left (unit left ell s precision).values (reciprocal left ell s precision) ell s v precision stage).values=
      (row right (unit right ell s precision).values (reciprocal right ell s precision) ell s v precision stage).values := by
  apply List.ext_getElem
  · exact (SEAEtaWeightedWork.output_length left _ _ _ _ _ _ _).trans (SEAEtaWeightedWork.output_length right _ _ _ _ _ _ _).symm
  · intro n hl hr
    have inside : n<precision := by simpa only [row,SEAEtaWeightedWork.output_length] using hl
    have coefficients : (row left (unit left ell s precision).values (reciprocal left ell s precision) ell s v precision stage).values.getD n 0=
        (row right (unit right ell s precision).values (reciprocal right ell s precision) ell s v precision stage).values.getD n 0 := by
      cases mode : left.modulus with
      | none => rw [integer_row_coefficient left ell s v precision stage n mode he hp inside,
          integer_row_coefficient right ell s v precision stage n (same.symm.trans mode) he hp inside]
      | some p =>
          have equal : ((row left (unit left ell s precision).values (reciprocal left ell s precision) ell s v precision stage).values.getD n 0 : ZMod p)=
              ((row right (unit right ell s precision).values (reciprocal right ell s precision) ell s v precision stage).values.getD n 0 : ZMod p) := by
            rw [modular_row_coefficient left ell s v precision stage n p mode he hp inside,
              modular_row_coefficient right ell s v precision stage n p (same.symm.trans mode) he hp inside]
          have congruent := (ZMod.intCast_eq_intCast_iff' _ _ p).mp equal
          have a := row_canonical left ell s v precision stage n p mode inside
          have b := row_canonical right ell s v precision stage n p (same.symm.trans mode) inside
          rwa [Int.emod_eq_of_lt a.1 a.2,Int.emod_eq_of_lt b.1 b.2] at congruent
    simpa only [List.getD_eq_getElem _ _ hl,List.getD_eq_getElem _ _ hr] using coefficients

theorem host_matrix_agreement (left right : Context) (ell verification : Nat)
    (same : left.modulus=right.modulus) (positive : 0<ell) :
    (SEAEtaPowerSumsWork.compute left ell verification).rows=(SEAEtaPowerSumsWork.compute right ell verification).rows := by
  rw [SEAEtaPowerSumsWork.rows_erasure,SEAEtaPowerSumsWork.rows_erasure]
  dsimp only [rows,SEAEtaQuotientWork.compute]
  congr 1
  apply List.map_congr_left
  intro i _
  exact row_host_agreement left right ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (SEAEtaParameterBounds.precision ell verification) (i+1) same positive (SEAEtaParameterBounds.precision_positive ell verification)

end Cryptopals.SEAEtaPowerSumsSemantics
