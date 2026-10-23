import SEAControllerRefinement59

set_option autoImplicit false
set_option maxHeartbeats 3000000

/-! End-to-end mathematical refinement of fast Python/C# SEA counting.
The program selects its own finite prime prefix, evaluates both generated
SEA branches with exact fallback, tries complete bounded group matching,
and refines remaining ambiguity with the manual Schoof source. No residue,
successful matching attempt, proposed order, or ordinary-curve premise is
supplied. Point-list exhaustion and every matching budget are permitted.

The source short-circuits on the first resolved state. Representing that
pure evaluation as a first-return scan of observation/refinement states
does not assert AST, compiler or machine-code verification. -/
namespace Cryptopals.SEAFastCount59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerSingletonState59 SEAControllerObservations59 SEAControllerRefinement59 SEAControllerResolve59
open SchoofPreparedHost SchoofPrimeResidue SchoofGeneralSource SchoofGeneralFrobenius SchoofAuxiliaryPrefix
open SEAEtaLocalizedNorm59
open SEACyclicKernelFrobenius59

noncomputable def recoverTrace {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field : Int) (observations : List Observation) (schoof : Int → Int) (points : List G) (bound budget : Nat) : Option Int :=
  firstResolve field points bound budget (observations.inits++refinementStates schoof observations)

theorem recover_trace_correct {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (observations : List Observation) (schoof : Int → Int) (points : List G) (bound budget : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (exact : ∀ o∈observations,actual%o.ell=schoof o.ell%o.ell)
    (wide : 2*bound<product observations) (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (orders : ∀ point∈points,(field+1-actual) • point=0) :
    recoverTrace field observations schoof points bound budget=some actual := by
  have stateValid : ∀ state∈observations.inits++refinementStates schoof observations,
      PrimeReady state 1 ∧ ∀ o∈state,Retains actual o := by
    intro state member
    rcases List.mem_append.mp member with early|refined
    · exact prefix_state_invariant actual observations state ready retains early
    · obtain ⟨stateReady,stateRetains,_⟩ := refinement_state_invariant actual schoof observations state ready retains exact refined
      exact ⟨stateReady,stateRetains⟩
  have refinedReady : PrimeReady (refineAll schoof observations) 1 :=
    ready_from_same_ells observations _ 1 ready (refineAll_preserves_auxiliaries schoof observations).symm
  have sameProduct : product (refineAll schoof observations)=product observations := by
    rw [← complete_refinement schoof observations]
    exact refine_selected_product _ _ _
  have fallback := resolve_singletons field actual (refineAll schoof observations) points bound budget
    refinedReady (refined_retains actual schoof observations retains exact)
    (refineAll_singletons actual schoof observations retains exact) (by simpa only [sameProduct] using wide) lower upper
  exact first_resolve_completes field actual points bound budget _ stateValid lower upper orders
    ⟨refineAll schoof observations,final_state_is_scheduled schoof observations,fallback⟩

noncomputable def recoverOrder (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool)
    (points : List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Nat) : Option Int := do
  let steps ← auxiliaryPrefix p
  let observations ← SEAControllerObservations59.collect backend p terms a b large integerRelation false steps
  let trace ← recoverTrace p observations (exactValue backend p a b large steps) points (2*p.sqrt+2) budget
  if trace.natAbs≤2*p.sqrt+1 && (observations.all fun o => trace%o.ell∈o.candidates) then
    some ((p:Int)+1-trace)
  else none

theorem recover_order_correct (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool)
    (points : List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Nat) :
    recoverOrder backend p terms a b large integerRelation points budget=
      some (Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int) := by
  classical
  obtain ⟨steps,selected,coprime,wide,_⟩ := prefix_correct p
  obtain ⟨observations,collected,ready,ells,members⟩ := collect_completes backend p terms a b large integerRelation false steps 1 coprime
  have positive : ∀ o∈observations,0<o.ell := by
    intro o member
    obtain ⟨head,tail,same⟩ := List.mem_iff_append.mp member
    rw [same] at ready
    exact ((ready_append head (o::tail) 1).mp ready).2.1
  have retains : ∀ o∈observations,Retains (actualTrace p a b) o :=
    fun o member => raw_member_retains _ o (positive o member) (members o member)
  have exact : ∀ o∈observations,actualTrace p a b%o.ell=exactValue backend p a b large steps o.ell%o.ell := by
    intro o member
    have natMember : o.ell.toNat∈steps.map Auxiliary.ell := by rw [← ells]; exact List.mem_map.mpr ⟨o,member,rfl⟩
    have intMember : o.ell∈steps.map fun step => (step.ell:Int) := by
      obtain ⟨step,belongs,same⟩ := List.mem_map.mp natMember
      refine List.mem_map.mpr ⟨step,belongs,?_⟩
      rw [same,Int.toNat_of_nonneg (le_of_lt (positive o member))]
    rw [exact_value_correct backend p a b large steps o.ell intMember,Int.emod_emod]
  have observationWidth : 2*(2*p.sqrt+2)<product observations := by simpa only [product,ells] using wide
  have hasse := actual_trace_hasse p a b
  have interval := SchoofTraceReduction.hasse_stopping_interval p (actualTrace p a b) hasse
  have accepted := SchoofTraceReduction.hasse_integer_sqrt_bound p (actualTrace p a b) hasse
  have orders : ∀ point∈points,((p:Int)+1-actualTrace p a b) • point=0 := by
    intro point _
    apply curve_order_kills_every_point p (actualTrace p a b)
    simp only [actualTrace]
    ring
  have recovered := recover_trace_correct p (actualTrace p a b) observations (exactValue backend p a b large steps)
    points (2*p.sqrt+2) budget ready retains exact observationWidth interval.1 interval.2 orders
  have allMembers : observations.all (fun o => actualTrace p a b%o.ell∈o.candidates)=true :=
    List.all_eq_true.mpr (fun o member => decide_eq_true (members o member))
  rw [recoverOrder,selected]
  change ((SEAControllerObservations59.collect backend p terms a b large integerRelation false steps).bind
    (fun observations => (recoverTrace p observations (exactValue backend p a b large steps) points (2*p.sqrt+2) budget).bind
      (fun trace => if trace.natAbs≤2*p.sqrt+1 && (observations.all fun o => trace%o.ell∈o.candidates) then
        some ((p:Int)+1-trace) else none)))=_
  rw [collected]
  change ((recoverTrace p observations (exactValue backend p a b large steps) points (2*p.sqrt+2) budget).bind
    (fun trace => if trace.natAbs≤2*p.sqrt+1 && (observations.all fun o => trace%o.ell∈o.candidates) then
      some ((p:Int)+1-trace) else none))=_
  rw [recovered]
  change (if (actualTrace p a b).natAbs≤2*p.sqrt+1 && (observations.all fun o => actualTrace p a b%o.ell∈o.candidates) then
    some ((p:Int)+1-actualTrace p a b) else none)=_
  simp only [accepted,decide_true,allMembers,Bool.and_self,ite_true]
  congr 1
  simp only [actualTrace]
  ring

theorem backends_agree (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool)
    (points : List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Nat) :
    recoverOrder .python p terms a b large integerRelation points budget=
      recoverOrder .csharp p terms a b large integerRelation points budget := by
  rw [recover_order_correct,recover_order_correct]

theorem no_wrong_or_exhaustion (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool)
    (points : List (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point) (budget : Nat) :
    ¬(recoverOrder backend p terms a b large integerRelation points budget=none ∨
      ∃ wrong, recoverOrder backend p terms a b large integerRelation points budget=some wrong ∧
        wrong≠(Nat.card (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).Point:Int)) := by
  simp only [recover_order_correct,Option.some_ne_none,Option.some.injEq,false_or]
  simp

end Cryptopals.SEAFastCount59
