import SEARegularSourceReturn59

set_option autoImplicit false
set_option maxHeartbeats 3200000
set_option linter.style.haveILetI false

/-! The guarded per-root program and first-return loop. Context choice
selects only a cubic Bezout certificate, before the eigenvalue scan;
the returned scalar is computed by the actual signed retry. -/
namespace Cryptopals.SEARegularRootLoop59

open Polynomial WeierstrassCurve.Affine
open SchoofSplitTermination SchoofComponentInvariant SchoofTorsionRing
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAEtaRationalDirection59 SEARegularCompiledKernel59 SEARegularCyclicKernel59
open SEAUnitCheckedExpression59 SEAFieldCheckedReturn59 SEARegularSourceReturn59
open SEARegularRetry59 SEAElkiesInstantiatedCallbacks SEAElkiesArrayReification
open SEAReconstructedRetry59 SEAReconstructedCompletion59 SEAInitialSourceChecks59
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59
open SEAElkiesReachedTrajectory

section Context

variable (p d terms : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (aNZ : (a:ZMod p)≠0) (bNZ : (b:ZMod p)≠0) (x : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber (2*d+1) terms (jInvariant (a:ZMod p) (b:ZMod p))).IsRoot x)
    (good : Good (evaluation (primeSpecialization p (2*d+1) admissible) x (jInvariant (a:ZMod p) (b:ZMod p)))
      (branchWitness (2*d+1) terms)) (python : Bool)

include positive admissible aNZ bNZ root good python

private theorem initial_setup :
    let K := SEARegularOriginalKernel59.nativeKernel (2*d+1) terms (primeSpecialization p (2*d+1) admissible)
      (a:ZMod p) (b:ZMod p) x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=cubic (a:ZMod p) (b:ZMod p) ∧ ctx.a=(a:ZMod p) ∧ ctx.python=python ∧
      Valid ctx.original ctx.curve (⟨K,none⟩ : RuntimeComponent (ZMod p)) ∧ RootNormalized (⟨K,none⟩ : RuntimeComponent (ZMod p)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit (2*d+1)) (2*d+1) := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using SEAEtaAnalyticConjugates.root_primitive (2*d+1) (by omega)
  obtain ⟨monic,_,degreePositive,_,squarefree,coprime⟩ := regular_initial_guards p (2*d+1) terms
    (SEAEtaAnalyticTwists.rootUnit (2*d+1)) primitive (by omega) _ _ _ x aNZ bNZ root good
  exact reconstructed_kernel_supplies_context p _ _ _ monic degreePositive squarefree coprime
    (small_integer_nonzero (2*d+1) ((algebraMap (ZMod p) (Ω p)).comp (primeSpecialization p (2*d+1) admissible))
      2 (by omega) (by omega)) python

noncomputable def context : Context p (Ω p) :=
  Classical.choose (initial_setup p d terms positive admissible a b aNZ bNZ x root good python)

noncomputable def rootScan : Option Nat :=
  eigenvalueRetry p d (context p d terms positive admissible a b aNZ bNZ x root good python)
    (SEARegularOriginalKernel59.nativeKernel (2*d+1) terms (primeSpecialization p (2*d+1) admissible)
      (a:ZMod p) (b:ZMod p) x)

theorem root_scan_completes :
    ∃ scalar : Fin (2*d+1), 0<scalar.val ∧ rootScan p d terms positive admissible a b aNZ bNZ x root good python=some scalar.val ∧
      (SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1))=
        (scalar.val:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar.val:ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  let f := primeSpecialization p (2*d+1) admissible
  let K := SEARegularOriginalKernel59.nativeKernel (2*d+1) terms f (a:ZMod p) (b:ZMod p) x
  let ctx := context p d terms positive admissible a b aNZ bNZ x root good python
  obtain ⟨homEq,originalEq,curveEq,aEq,_,valid,normalized⟩ :=
    Classical.choose_spec (initial_setup p d terms positive admissible a b aNZ bNZ x root good python)
  change ctx.original=K at originalEq
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit (2*d+1)) (2*d+1) := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using SEAEtaAnalyticConjugates.root_primitive (2*d+1) (by omega)
  obtain ⟨P,order,kernelP⟩ := SEARegularOriginalKernel59.accepted_original_kernel p
    (SEAEtaAnalyticTwists.rootUnit (2*d+1)) (2*d+1) terms primitive (by omega) f (a:ZMod p) (b:ZMod p) x aNZ bNZ root good
  rw [show (2*d+1-1)/2=d by omega] at kernelP
  obtain ⟨generator,generatorOrder,full⟩ := original_generator_cast p d a b K ⟨P,order,kernelP⟩
  have full' : ctx.original.map (algebraMap (ZMod p) (Ω p))=cyclicKernel Point.xCoord generator d := by
    simpa only [originalEq] using full
  have monic := (SEARegularOriginalKernel59.native_kernel_monic_degree (2*d+1) terms f (a:ZMod p) (b:ZMod p) x).1
  exact SEACheckedRetryCompletion59.actual_checked_retry_completes p d a b ctx homEq aEq curveEq positive
    (Nat.odd_iff.mp ((Fact.out : Nat.Prime p).odd_of_ne_two (by omega)))
    (SEAAcceptedRationalKernel59.auxiliary_characteristic_excluded p (2*d+1) f)
    generator generatorOrder full' (fieldCoefficients p K) (field_low_nonempty p K) (field_low_leading_one p K monic)
    (by simpa only [originalEq] using field_low_encoding p K monic) ⟨K,none⟩ valid normalized

end Context

section Return

variable (p d terms budget : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (aNZ : (a:ZMod p)≠0) (bNZ : (b:ZMod p)≠0) (integerRelation : Bool) (difference : List Int) (python : Bool)

noncomputable def rootReturn (x : ZMod p)
    (selected : x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference) : Option (ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : NeZero (2:ZMod p) := ⟨small_integer_nonzero (2*d+1) (primeSpecialization p (2*d+1) admissible) 2 (by omega) (by omega)⟩
  have root := SEASelectedEtaRoots59.returned_root p (2*d+1) terms budget (by omega) admissible integerRelation
    (integerJ p (a:ZMod p) (b:ZMod p)) difference x selected
  rw [integer_j_cast] at root
  exact match checked : checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x
      (jInvariant (a:ZMod p) (b:ZMod p))) (branchWitness (2*d+1) terms) with
  | none => none
  | some result =>
    (rootScan p d terms positive admissible a b aNZ bNZ x root
      ((checked_value_some_iff _ _ result).mp checked).1 python).map
        (fun (scalar : Nat) => (scalar:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar:ZMod (2*d+1)))

theorem root_return_some_actual (x : ZMod p)
    (selected : x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference) (value : ZMod (2*d+1))
    (returned : rootReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python x selected=some value) :
    value=(SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1)) := by
  unfold rootReturn at returned
  split at returned
  · contradiction
  · rename_i result checked
    have : NeZero (2*d+1) := ⟨by omega⟩
    have : NeZero (2:ZMod p) := ⟨small_integer_nonzero (2*d+1) (primeSpecialization p (2*d+1) admissible)
      2 (by omega) (by omega)⟩
    have root := SEASelectedEtaRoots59.returned_root p (2*d+1) terms budget (by omega) admissible integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference x selected
    rw [integer_j_cast] at root
    have good := ((checked_value_some_iff _ _ result).mp checked).1
    obtain ⟨scalar,_,completed,trace⟩ := root_scan_completes p d terms positive admissible a b aNZ bNZ x root good python
    dsimp only at returned
    rw [completed] at returned
    exact (Option.some.inj returned).symm.trans trace.symm

theorem root_return_of_checked (x : ZMod p)
    (selected : x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference) (result : ZMod p)
    (checked : checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x
      (jInvariant (a:ZMod p) (b:ZMod p))) (branchWitness (2*d+1) terms)=some result) :
    rootReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python x selected=
      some (SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : NeZero (2:ZMod p) := ⟨small_integer_nonzero (2*d+1) (primeSpecialization p (2*d+1) admissible)
    2 (by omega) (by omega)⟩
  have root := SEASelectedEtaRoots59.returned_root p (2*d+1) terms budget (by omega) admissible integerRelation
    (integerJ p (a:ZMod p) (b:ZMod p)) difference x selected
  rw [integer_j_cast] at root
  have good := ((checked_value_some_iff _ _ result).mp checked).1
  obtain ⟨scalar,_,completed,trace⟩ := root_scan_completes p d terms positive admissible a b aNZ bNZ x root good python
  unfold rootReturn
  split
  · rename_i rejected
    have impossible : (none:Option (ZMod p))=some result := rejected.symm.trans checked
    cases impossible
  · rename_i actual actualChecked
    change (rootScan p d terms positive admissible a b aNZ bNZ x root good python).map
      (fun (scalar : Nat) => (scalar:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar:ZMod (2*d+1)))=_
    rw [completed]
    exact congrArg some trace.symm

theorem root_return_none_iff (x : ZMod p)
    (selected : x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference) :
    rootReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python x selected=none ↔
      checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x
        (jInvariant (a:ZMod p) (b:ZMod p))) (branchWitness (2*d+1) terms)=none := by
  constructor
  · intro rejected
    cases checked : checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x
        (jInvariant (a:ZMod p) (b:ZMod p))) (branchWitness (2*d+1) terms) with
    | none => rfl
    | some result =>
      have accepted := root_return_of_checked p d terms budget positive admissible a b aNZ bNZ
        integerRelation difference python x selected result checked
      have impossible : (none:Option (ZMod (2*d+1)))=some (SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1)) :=
        rejected.symm.trans accepted
      cases impossible
  · intro rejected
    unfold rootReturn
    split
    · rfl
    · rename_i result checked
      have impossible : (none:Option (ZMod p))=some result := rejected.symm.trans checked
      cases impossible

end Return

def firstSome {T : Type*} : List (Option T) → Option T
  | [] => none
  | none::rest => firstSome rest
  | some x::_ => some x

theorem first_some_is_member {T : Type*} (items : List (Option T)) (value : T)
    (returned : firstSome items=some value) : some value∈items := by
  induction items with
  | nil => contradiction
  | cons head rest ih =>
    cases head with
    | none => exact List.mem_cons_of_mem _ (ih returned)
    | some x =>
      have same : x=value := Option.some.inj returned
      subst value
      exact List.mem_cons_self

theorem first_some_none_iff {T : Type*} (items : List (Option T)) :
    firstSome items=none ↔ ∀ item∈items, item=none := by
  induction items with
  | nil => simp [firstSome]
  | cons head rest ih => cases head <;> simp [firstSome,ih]

section Loop

variable (p d terms budget : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (aNZ : (a:ZMod p)≠0) (bNZ : (b:ZMod p)≠0) (integerRelation : Bool) (difference : List Int) (python : Bool)

noncomputable def elkiesReturn : Option (ZMod (2*d+1)) :=
  firstSome ((SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
    (integerJ p (a:ZMod p) (b:ZMod p)) difference).attach.map fun candidate =>
      rootReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python candidate.val candidate.property)

theorem elkies_return_some_actual (value : ZMod (2*d+1))
    (returned : elkiesReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python=some value) :
    value=(SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1)) := by
  obtain ⟨candidate,_,accepted⟩ := List.mem_map.mp (first_some_is_member _ value returned)
  exact root_return_some_actual p d terms budget positive admissible a b aNZ bNZ integerRelation difference python
    candidate.val candidate.property value accepted

theorem elkies_return_none_iff :
    elkiesReturn p d terms budget positive admissible a b aNZ bNZ integerRelation difference python=none ↔
      ∀ x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
        (integerJ p (a:ZMod p) (b:ZMod p)) difference,
        checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x
          (jInvariant (a:ZMod p) (b:ZMod p))) (branchWitness (2*d+1) terms)=none := by
  rw [elkiesReturn,first_some_none_iff]
  constructor
  · intro all x member
    have returned := all _ (List.mem_map.mpr ⟨⟨x,member⟩,by simp,rfl⟩)
    exact (root_return_none_iff p d terms budget positive admissible a b aNZ bNZ integerRelation difference python x member).mp returned
  · intro all item member
    obtain ⟨candidate,_,rfl⟩ := List.mem_map.mp member
    exact (root_return_none_iff p d terms budget positive admissible a b aNZ bNZ integerRelation difference python
      candidate.val candidate.property).mpr (all candidate.val candidate.property)

end Loop

end Cryptopals.SEARegularRootLoop59
