import SEAFastObservation59
import SEAControllerSingletonState59
import SchoofAuxiliaryPrefix

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Computed observation collection and exact refinement for the native SEA
controller. The ordinary flag only enables an optimization: neither its
truth nor a retained-residue assumption is required by these endpoints. -/
namespace Cryptopals.SEAControllerObservations59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SchoofPreparedHost SchoofPrimeResidue SchoofGeneralSource SchoofGeneralFrobenius
open SEAEtaLocalizedNorm59 SEAFastObservation59
open SEACyclicKernelFrobenius59

def nextOrdinary (ordinary : Bool) (o : Observation) : Bool :=
  ordinary || (o.candidates.length=1 && chosen o≠0)

noncomputable def collect (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation : Bool) : Bool → List (Auxiliary p) → Option (List Observation)
  | _, [] => some []
  | ordinary, step::rest => do
      let observed ← observe backend p terms a b large integerRelation ordinary step
      let tail ← collect backend p terms a b large integerRelation (nextOrdinary ordinary observed) rest
      some (observed::tail)

theorem raw_member_retains (actual : Int) (o : Observation) (_positive : 0<o.ell)
    (member : actual%o.ell∈o.candidates) : Retains actual o := by
  refine ⟨by intro empty; simp [empty] at member,?_⟩
  exact List.mem_map.mpr ⟨actual%o.ell,member,Int.emod_emod _ _⟩

theorem collect_completes (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation ordinary : Bool) (steps : List (Auxiliary p)) (modulus : Nat)
    (coprime : CoprimePrefix steps modulus) :
    ∃ observations, collect backend p terms a b large integerRelation ordinary steps=some observations ∧
      PrimeReady observations modulus ∧ observations.map (fun o => o.ell.toNat)=steps.map Auxiliary.ell ∧
      (∀ o∈observations,actualTrace p a b%o.ell∈o.candidates) := by
  induction steps generalizing ordinary modulus with
  | nil => exact ⟨[],rfl,trivial,rfl,by simp⟩
  | cons step rest ih =>
    obtain ⟨observed,returned,ellEq,member⟩ := observation_completes backend p terms a b large integerRelation ordinary step
    obtain ⟨headCoprime,tailCoprime⟩ := coprime
    obtain ⟨tail,tailReturned,tailReady,tailElls,tailMembers⟩ :=
      ih (nextOrdinary ordinary observed) (modulus*step.ell) tailCoprime
    have positive : (0:Int)<step.ell := by dsimp only [Auxiliary.ell]; omega
    have ellNat : observed.ell.toNat=step.ell := by rw [ellEq,Int.toNat_natCast]
    refine ⟨observed::tail,?_,?_,?_,?_⟩
    · rw [collect,returned]
      change ((collect backend p terms a b large integerRelation (nextOrdinary ordinary observed) rest).bind
        (fun output => some (observed::output)))=some (observed::tail)
      rw [tailReturned]
      rfl
    · exact ⟨by simpa only [ellEq] using positive,by rw [ellNat]; exact step.prime,
        by simpa only [ellNat] using headCoprime,by simpa only [ellNat] using tailReady⟩
    · simp only [List.map_cons,ellNat,tailElls]
    · intro o belongs
      rcases List.mem_cons.mp belongs with same|belongs
      · simpa only [same] using member
      · exact tailMembers o belongs

noncomputable def exactValue (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) : List (Auxiliary p) → Int → Int
  | [], _ => 0
  | step::rest, ell => if ell=(step.ell:Int) then
      ((residue (K := Ω p) backend p a b large step).map fun value => (value.1:Int)).getD 0
    else exactValue backend p a b large rest ell

theorem exact_value_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (steps : List (Auxiliary p)) (ell : Int)
    (member : ell∈steps.map fun step => (step.ell:Int)) :
    exactValue backend p a b large steps ell=actualTrace p a b%ell := by
  induction steps with
  | nil => simp at member
  | cons step rest ih =>
    by_cases same : ell=(step.ell:Int)
    · obtain ⟨attempts,tests,returned,_,_⟩ := residue_correct (K := Ω p) backend p a b large step
      have positive : (0:Int)<step.ell := by dsimp only [Auxiliary.ell]; omega
      simp only [exactValue,same,ite_true,returned,Option.map_some,Option.getD_some]
      rw [Int.toNat_of_nonneg (Int.emod_nonneg _ (ne_of_gt positive))]
    · simp only [List.map_cons,List.mem_cons] at member
      simp only [exactValue,same,ite_false]
      exact ih (member.resolve_left same)

theorem ready_from_same_ells (original refined : List Observation) (modulus : Nat)
    (ready : PrimeReady original modulus)
    (same : original.map Observation.ell=refined.map Observation.ell) : PrimeReady refined modulus := by
  induction original generalizing refined modulus with
  | nil =>
    have empty : refined=[] := List.map_eq_nil_iff.mp same.symm
    subst refined
    trivial
  | cons o rest ih =>
    cases refined with
    | nil => simp at same
    | cons r tail =>
      obtain ⟨head,tailSame⟩ := List.cons.inj same
      obtain ⟨positive,prime,coprime,tailReady⟩ := ready
      refine ⟨by simpa only [← head] using positive,by simpa only [← head] using prime,
        by simpa only [← head] using coprime,?_⟩
      simpa only [← head] using ih tail _ tailReady tailSame

theorem refined_retains (actual : Int) (schoof : Int → Int) (observations : List Observation)
    (retains : ∀ o∈observations,Retains actual o)
    (exact : ∀ o∈observations,actual%o.ell=schoof o.ell%o.ell) :
    ∀ o∈refineAll schoof observations,Retains actual o := by
  intro o member
  obtain ⟨original,belongs,same⟩ := List.mem_map.mp member
  subst o
  obtain ⟨value,singleton,correct⟩ := refined_singleton_correct actual schoof original (retains original belongs) (exact original belongs)
  have ellEq : (refine schoof original).ell=original.ell := by
    by_cases multiple : 1<original.candidates.length <;> simp [refine,multiple]
  refine ⟨by simp only [singleton]; simp,?_⟩
  simpa only [ellEq,singleton,List.map_cons,List.map_nil,List.mem_singleton] using correct

end Cryptopals.SEAControllerObservations59
