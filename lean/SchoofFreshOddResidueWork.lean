import SchoofFreshPrimeContext
import SchoofInitializedRetryWork
import SchoofInitialRetryCorrectness
import SchoofPrimeResidue

set_option autoImplicit false

/-! Complete fresh-factory odd residue: manual coefficient generation,
computed leading inverse, one torsion constructor, once-only global
checks, and every factor/sign retry. Geometric hypotheses are derived
from the actual smooth curve and the actual auxiliary prime. The trace
is a theorem conclusion; it is not an input to the computation. -/
namespace Cryptopals.SchoofFreshOddResidueWork

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofPointRuntime
open SchoofFreshPrimeContext SchoofPreparedStartContracts SchoofPreparedRootTransport
open SchoofPartialRetryWork SchoofGeneratedRetryWork SchoofWholeNormSplitWork

variable {p height : Nat} [Fact (Nat.Prime p)]

theorem original_squarefree (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    Squarefree (original args) := by
  have : (SchoofTorsionRing.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic :=
    inferInstanceAs ((QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic)
  exact SchoofGeneralTorsion.division_polynomial_squarefree p args.a args.b (ell args) args.indexPrimeToField

theorem original_coprime (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    IsCoprime (original args) (denote p (cubic args)) := by
  classical
  let K := AlgebraicClosure (ZMod p)
  have := SchoofPrimeResidue.short_curve_isElliptic (K := K) p args.a args.b
  have : (QuadraticTwistCount.shortCurve (algebraMap (ZMod p) K (args.a : ZMod p))
      (algebraMap (ZMod p) K (args.b : ZMod p))).IsElliptic := by
    simpa only [map_intCast] using
      (inferInstanceAs ((QuadraticTwistCount.shortCurve (args.a : K) (args.b : K)).IsElliptic))
  have unit := SchoofOddVertical.odd_division_cubic_coprime (K := K)
    (args.a : ZMod p) (args.b : ZMod p) (ell args/2)
  have index : 2*(ell args/2)+1=ell args := by have := auxiliary_odd args; omega
  rw [index] at unit
  have meaning := SchoofOddVertical.integer_cubic p args.a args.b
  change denote p (cubic args)=_ at meaning
  rw [meaning]
  exact unit

theorem modulus_squarefree (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    Squarefree (denote p ((context args).initial++[1])) :=
  Squarefree.squarefree_of_dvd (modulus_divides_original args) (original_squarefree args)

theorem modulus_coprime (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    IsCoprime (denote p ((context args).initial++[1])) (denote p (cubic args)) := by
  obtain ⟨u,v,bezout⟩ := original_coprime args
  obtain ⟨other,equation⟩ := modulus_divides_original args
  refine ⟨u*other,v,?_⟩
  rw [equation] at bezout
  convert bezout using 1; ring

theorem two_nonzero (args : Parameters p height) : (2 : ZMod p)≠0 :=
  SchoofPrimeResidue.two_nonzero p args.large

theorem no_root_bound (args : Parameters p height) (stored : List Int)
    (found : (none : Option (List Int))=some stored) :
    SchoofSignedProductWork.Bounded height (width args) stored := by cases found

theorem no_root_law (args : Parameters p height) (stored : List Int)
    (found : (none : Option (List Int))=some stored) :
    SchoofConstructedFrobeniusWork.RootLaw p (context args).initial (context args).cubic stored := by cases found

noncomputable def node (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    Node p height (width args) :=
  SchoofInitializedRetryWork.node (context args) (input args) none
    (no_root_bound args) (no_root_law args) (room args) (modulus_squarefree args)
    (two_nonzero args) (modulus_coprime args)

theorem initial_valid (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    SchoofComponentInvariant.Valid (original args) (denote p (cubic args))
      (component (node args).val.context (node args).val.prepared.root) :=
  prepared_valid (context args) (original args) (modulus_divides_original args) args.a none (no_root_law args)

noncomputable def execute (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :=
  SchoofInitialRetryWork.execute (context args) (input args) (node args)

noncomputable def cost (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] : Nat :=
  SchoofWeightedMemoBounds.total (SchoofFreshDivisionWork.compute args.csharp p args.a args.b (ell args))+
    SchoofModulusConstructionWork.cost args.csharp p (raw args).values.dropLast
      (SchoofFactorChildConstruction.inputLead (raw args)) (SchoofFactorChildConstruction.input_lead_nonzero (raw args))+
    (initializeValues (context args) args.a none).cost+work (execute args).tree+8

noncomputable def budget (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] : Nat :=
  SchoofFreshDivisionWork.budget args.csharp height height (ell args)+
    SchoofModulusConstructionWork.budget args.csharp height (width args)+initialBudget (context args)+
    SchoofInitialRetryWork.firstPrice (context args) (input args) (node args)+
    (4*(((ell args)^2-1)/2)-2)*SchoofRetryUniformBudget.uniformBudget (context args) (input args)+8

theorem complete_cost (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    cost args+retained nodePotential (execute args).tree≤budget args := by
  have prepared := SchoofInitializedRetryWork.complete_cost (context args) (input args) none
    (no_root_bound args) (no_root_law args) (room args) (modulus_squarefree args)
    (two_nonzero args) (modulus_coprime args)
  have weight := SchoofInitializedRetryWork.unsigned_weight (context args) (input args)
    (no_root_bound args) (no_root_law args) (room args) (modulus_squarefree args)
    (two_nonzero args) (modulus_coprime args)
  change nodeWeight (node args)=2*(context args).initial.length at weight
  change (initializeValues (context args) args.a none).cost+work (execute args).tree+
    retained nodePotential (execute args).tree ≤ initialBudget (context args)+
      SchoofInitialRetryWork.firstPrice (context args) (input args) (node args)+
      (2*nodeWeight (node args)-2)*SchoofRetryUniformBudget.uniformBudget (context args) (input args) at prepared
  rw [weight,← Nat.mul_assoc,show 2*2=4 from rfl,degree_exact] at prepared
  have generated := preparation_cost args
  have normalized := normalization_cost args
  unfold cost budget
  omega

theorem exact_residue (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    (execute args).answer=some ((SchoofGeneralFrobenius.actualTrace p args.a args.b%(ell args : Int)).toNat) := by
  classical
  let K := AlgebraicClosure (ZMod p)
  have := SchoofPrimeResidue.short_curve_isElliptic (K := K) p args.a args.b
  let : (QuadraticTwistCount.shortCurve ((input args).a : K) (args.b : K)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (args.a : K) (args.b : K)).IsElliptic
    infer_instance
  have positive : 0 < ell args := by have := auxiliary_large args; omega
  have actualBound : (SchoofGeneralFrobenius.actualTrace p args.a args.b%(ell args : Int)).toNat<ell args := by
    have bound := Int.emod_lt_of_pos (SchoofGeneralFrobenius.actualTrace p args.a args.b)
      (by exact_mod_cast positive : (0 : Int)<ell args)
    omega
  have oddField : p%2=1 := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by have := args.large; omega)
  have geometry := SchoofDivisionRoots.geometry_from_group_scan p (algebraMap (ZMod p) K) args.a args.b
    (ell args) (SchoofGeneralFrobenius.actualTrace p args.a args.b%(ell args : Int)).toNat
    args.indexPrime (auxiliary_odd args) (SchoofGeneralFrobenius.actual_group_scan p args.a args.b (ell args) positive)
  exact SchoofInitialRetryCorrectness.execute_correct (context args) (input args)
    (algebraMap (ZMod p) K) (cubic args) args.b (original args) rfl oddField
    (SchoofPrimeResidue.two_nonzero p args.large) _ actualBound geometry (node args) rfl (initial_valid args)

theorem exact_with_cost (args : Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic] :
    (execute args).answer=some ((SchoofGeneralFrobenius.actualTrace p args.a args.b%(ell args : Int)).toNat) ∧
      cost args≤budget args := by
  have bounded := complete_cost args
  exact ⟨exact_residue args,by omega⟩

end Cryptopals.SchoofFreshOddResidueWork
