import SEAEtaNewtonSourceInputs
import SEAEtaNewtonTotalBridge
import SEAEtaNewtonLoopRecovery
import SEAEtaIntegerExtraction59

set_option autoImplicit false

/-! The actual weighted eta rows discharge every series-Newton recurrence.
The integral norm supplies exactness; ring maps include composite moduli.
Finite support is a proved prefix property. Runtime acceptance is a result. -/
namespace Cryptopals.SEAEtaNewtonNormSource

open SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonLayout
open SEAEtaNewtonSourceInputs SEAEtaNewtonSemantics SEAEtaNewtonLoopRecovery
open SEAEtaNewtonTotalBridge SEAEtaPhase SEAEtaIntegerExtraction59

variable {R : Type*} [CommRing R]

theorem primitive_exists (ell : Nat) (positive : 0 < ell) :
    ∃ zeta : Complexˣ,IsPrimitiveRoot zeta ell := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell : Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot z ell := Complex.isPrimitiveRoot_exp ell (Nat.ne_of_gt positive)
  exact ⟨zeta,IsPrimitiveRoot.coe_units_iff.mp primitive⟩

noncomputable def finiteNorm (ell verification : Nat) [NeZero ell] (i : Nat) : Nat→Int :=
  finitePrefix (integerCoefficients ell verification i) (SEAEtaParameterBounds.precision ell verification)

theorem norm_identity (ell verification i n : Nat) [NeZero ell]
    (stage : i ≤ ell+1) (inside : n < SEAEtaParameterBounds.precision ell verification) :
    (i : Int)*integerCoefficients ell verification i n=
      -hostNewtonTotal ell (SEAEtaParameters.sourceV ell) i
        (SEAEtaParameterBounds.precision ell verification) n
        (fun j => SEAEtaFiniteHostLoop.finiteTargetCell (R := Int) ell
          (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) j
          (SEAEtaParameterBounds.precision ell verification)) (integerCoefficients ell verification) := by
  obtain ⟨zeta,primitive⟩ := primitive_exists ell (NeZero.pos ell)
  exact SEAEtaIntegerSource59.source_newton_recurrence zeta ell (SEAEtaParameters.sourceS ell)
    (SEAEtaParameters.sourceV ell) (SEAEtaParameterBounds.precision ell verification)
    (NeZero.pos ell) primitive i n stage inside

theorem finite_norm_base (ell verification : Nat) [NeZero ell] :
    finiteNorm ell verification 0=SEAEtaPowerStreams.oneStream := by
  have base := (SEAEtaIntegerSource59.integer_source_prefix_complete ell (SEAEtaParameters.sourceS ell)
    (SEAEtaParameters.sourceV ell) (SEAEtaParameterBounds.precision ell verification) (NeZero.pos ell)).1
  funext n
  by_cases inside : n < SEAEtaParameterBounds.precision ell verification
  · exact (show finiteNorm ell verification 0 n=integerCoefficients ell verification 0 n by
      simp only [finiteNorm,finitePrefix,inside,↓reduceIte]).trans (base n inside)
  · have hp := SEAEtaParameterBounds.precision_positive ell verification
    have nonzero : n≠0 := by omega
    simp only [finiteNorm,finitePrefix,inside,↓reduceIte,SEAEtaPowerStreams.oneStream,nonzero]

theorem mapped_norm_base (f : Int→+*R) (ell verification : Nat) [NeZero ell] :
    (fun n => f (finiteNorm ell verification 0 n))=SEAEtaPowerStreams.oneStream := by
  funext n
  rw [congrFun (finite_norm_base ell verification) n]
  dsimp only [SEAEtaPowerStreams.oneStream]
  split_ifs <;> simp only [map_one,map_zero]

theorem mapped_norm_supported (f : Int→+*R) (context : Context) (ell verification : Nat) [NeZero ell] :
    Supported .series (config context ell verification) (fun i n => f (finiteNorm ell verification i n)) := by
  intro i _ n outside
  have beyond : ¬n < SEAEtaParameterBounds.precision ell verification := by
    change SEAEtaParameterBounds.precision ell verification ≤ n at outside
    omega
  simp only [finiteNorm,finitePrefix,beyond,↓reduceIte,map_zero]

theorem source_zero_cell (f : Int→+*R) (context : Context) (ell verification n : Nat) [NeZero ell] :
    f ((sums context ell verification 0).getD n 0)=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) 0 (SEAEtaParameterBounds.precision ell verification) n := by
  rw [sums,SEAEtaPowerSumsWork.rows_erasure,SEAEtaPowerSumsLoop.rows,List.getD_cons_zero]
  dsimp only [SEAEtaPowerSumsLoop.zeroRow]
  cases n with
  | zero =>
      have hp := SEAEtaParameterBounds.precision_positive ell verification
      have expanded := Nat.mul_pos (NeZero.pos ell) hp
      simp [SEAEtaFiniteHostLoop.finiteTargetCell,SEAEtaPowerStreams.finite_power_stream_exact,
        SEAEtaPowerStreams.powerStream,finitePrefix,SEAEtaPowerStreams.oneStream,sourceIndex,hp,expanded]
  | succ n =>
      have nonzero : ell*(n+1)≠0 := Nat.ne_of_gt (Nat.mul_pos (NeZero.pos ell) (by omega))
      simp [SEAEtaFiniteHostLoop.finiteTargetCell,SEAEtaPowerStreams.finite_power_stream_exact,
        SEAEtaPowerStreams.powerStream,finitePrefix,SEAEtaPowerStreams.oneStream,sourceIndex,nonzero]

theorem source_cell (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i n : Nat) [NeZero ell] (positive : 0 < i) (stage : i ≤ ell+1)
    (inside : n < SEAEtaParameterBounds.precision ell verification) :
    f ((sums context ell verification i).getD n 0)=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) i (SEAEtaParameterBounds.precision ell verification) n := by
  rw [positive_row context ell verification i positive stage]
  exact SEAEtaPowerSumsSemantics.row_source_coefficient f context preserves ell
    (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (SEAEtaParameterBounds.precision ell verification) i n (NeZero.pos ell)
    (SEAEtaParameterBounds.precision_positive ell verification) inside

theorem mapped_recurrence (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i : Nat) [NeZero ell] (stage : i ≤ ell+1) :
    Recurrence .series (config context ell verification) (fun j => stream f (sums context ell verification j))
      (fun j n => f (finiteNorm ell verification j n)) i := by
  intro n inside
  have hn : n < SEAEtaParameterBounds.precision ell verification := inside
  let oldS : Nat→Nat→Int := fun j => SEAEtaFiniteHostLoop.finiteTargetCell (R := Int) ell
    (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) j
    (SEAEtaParameterBounds.precision ell verification)
  let oldC := integerCoefficients ell verification
  have identity : (i : Int)*oldC i n=
      -total .series (config context ell verification) oldS oldC i i 1 n := by
    rw [series_host_total _ _ _ _ _ hn]
    exact norm_identity ell verification i n stage hn
  have mapped := congrArg f identity
  simp only [map_mul,map_natCast,map_neg,total_map] at mapped
  have transferred : total .series (config context ell verification)
      (fun j => stream f (sums context ell verification j)) (fun j k => f (finiteNorm ell verification j k)) i i 1 n=
      total .series (config context ell verification) (fun j k => f (oldS j k)) (fun j k => f (oldC j k)) i i 1 n := by
    apply total_prefix_congr _ _ _ _ _ _ i i 1 n (SEAEtaParameterBounds.precision ell verification) (by omega) (by omega) hn
    · intro j positive within k before
      change f ((sums context ell verification j).getD k 0)=f (oldS j k)
      rw [source_cell f context preserves ell verification j k positive (within.trans stage) before]
      exact (SEAEtaCoefficientNaturality59.finite_target_map f ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) j (SEAEtaParameterBounds.precision ell verification) k).symm
    · intro j _ k before
      simp only [finiteNorm,finitePrefix,before,↓reduceIte,oldC]
  rw [transferred]
  simpa only [finiteNorm,finitePrefix,hn,↓reduceIte,oldC] using mapped

theorem integer_complete (context : Context) (ell verification : Nat) [NeZero ell]
    (mode : context.modulus=none) :
    (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).failure=none ∧
      Correct (RingHom.id Int) (finiteNorm ell verification)
        (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).history
        (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).completed :=
  SEAEtaNewtonLoopRecovery.integer_complete context .series _ _ _ mode
    (mapped_norm_base (RingHom.id Int) ell verification)
    (mapped_norm_supported (RingHom.id Int) context ell verification)
    (fun i _ stage => mapped_recurrence (RingHom.id Int) context (integer_normalization context mode) ell verification i stage)

theorem modular_complete (context : Context) (ell verification p : Nat) [NeZero ell]
    (mode : context.modulus=some p) (units : ∀ i,0 < i → i ≤ ell+1 → i.Coprime p) :
    (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).failure=none ∧
      Correct (Int.castRingHom (ZMod p)) (fun i n => (finiteNorm ell verification i n : ZMod p))
        (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).history
        (SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)).completed :=
  SEAEtaNewtonLoopRecovery.composite_complete context .series _ _ p _ mode
    (mapped_norm_base (Int.castRingHom (ZMod p)) ell verification)
    (mapped_norm_supported (Int.castRingHom (ZMod p)) context ell verification) units
    (fun i _ stage => mapped_recurrence (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell verification i stage)

theorem integer_cells (context : Context) (ell verification i n : Nat) [NeZero ell]
    (mode : context.modulus=none) (stage : i ≤ ell+1) (inside : n < SEAEtaParameterBounds.precision ell verification) :
    ((SEAEtaNewtonLoop.compute context .series (config context ell verification)
      (sums context ell verification)).history i).getD n 0=integerCoefficients ell verification i n := by
  obtain ⟨accepted,recovered⟩ := integer_complete context ell verification mode
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .series _ _ accepted).1
  have before : i < (SEAEtaNewtonLoop.compute context .series (config context ell verification)
      (sums context ell verification)).completed := by
    change _=(ell+1)+1 at count
    omega
  have cell := congrFun (recovered i before) n
  simpa only [stream,RingHom.id_apply,finiteNorm,finitePrefix,inside,↓reduceIte] using cell

theorem modular_cells (context : Context) (ell verification p i n : Nat) [NeZero ell]
    (mode : context.modulus=some p) (units : ∀ i,0 < i → i ≤ ell+1 → i.Coprime p)
    (stage : i ≤ ell+1) (inside : n < SEAEtaParameterBounds.precision ell verification) :
    (((SEAEtaNewtonLoop.compute context .series (config context ell verification)
      (sums context ell verification)).history i).getD n 0 : ZMod p)=(integerCoefficients ell verification i n : ZMod p) := by
  obtain ⟨accepted,recovered⟩ := modular_complete context ell verification p mode units
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .series _ _ accepted).1
  have before : i < (SEAEtaNewtonLoop.compute context .series (config context ell verification)
      (sums context ell verification)).completed := by
    change _=(ell+1)+1 at count
    omega
  have cell := congrFun (recovered i before) n
  simpa only [stream,Int.coe_castRingHom,finiteNorm,finitePrefix,inside,↓reduceIte] using cell

end Cryptopals.SEAEtaNewtonNormSource
