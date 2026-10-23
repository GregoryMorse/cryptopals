import SEARegularRootLoop59
import SEAUnitGuardedAtkin59
import SchoofGeneralSource
import SEAControllerFallback

set_option autoImplicit false
set_option maxHeartbeats 3200000

/-! The actual generated-root Elkies, guarded cached Atkin and exact
Schoof fallback branches produce observations containing the true trace.
Neither retained residues nor an ordinary-curve hypothesis is an input. -/
namespace Cryptopals.SEAFastObservation59

open Polynomial WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaGeneratedRows59
open SEARegularSourceReturn59 SEARegularRootLoop59 SEAControllerFallback
open SchoofPreparedHost SchoofPrimeResidue SchoofGeneralFrobenius SchoofGeneralSource
open SEACyclicKernelFrobenius59

def isPython : Backend → Bool
  | .python => true
  | .csharp => false

theorem trace_val (ell : Nat) [NeZero ell] (actual : Int) :
    ((actual:ZMod ell).val:Int)=actual%(ell:Int) := by
  rw [ZMod.val_intCast]

noncomputable def candidateInts (ell : Nat) [Fact (Nat.Prime ell)] (p order : Nat) : List Int := by
  classical
  exact ((List.range ell).filter fun (value : Nat) =>
    (value:ZMod ell)∈SEAAtkinCandidateScan.candidates ell (p:ZMod ell) order).map (fun (value : Nat) => (value:Int))

theorem candidate_ints_contains (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (p order : Nat) (actual : Int)
    (member : (actual:ZMod ell)∈SEAAtkinCandidateScan.candidates ell (p:ZMod ell) order) :
    actual%(ell:Int)∈candidateInts ell p order := by
  classical
  apply List.mem_map.mpr
  refine ⟨(actual:ZMod ell).val,List.mem_filter.mpr ⟨List.mem_range.mpr (ZMod.val_lt _),?_⟩,trace_val ell actual⟩
  simpa only [ZMod.natCast_zmod_val,decide_eq_true_eq] using member

noncomputable def difference (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (a b : ZMod p) (integerRelation : Bool) : List Int :=
  let cells := generatedCells p ell terms integerRelation (integerJ p a b)
  SchoofIntBridge.sourceIntegerAdd p (SchoofTwoPower.monicArrayPowerX p cells.dropLast p)
    (SchoofIntBridge.sourceIntegerNeg p [0,1])

noncomputable def fast (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (integerRelation ordinary : Bool) (step : Auxiliary p) : Option Observation := by
  classical
  let _ : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  let _ : Fact (Nat.Prime (2*step.m+1)) := ⟨step.prime⟩
  let _ : NeZero step.ell := ⟨by dsimp only [Auxiliary.ell]; omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  exact if admissible : step.ell+1<p then
    if boundary : 7<p then
      if aNZ : (a:ZMod p)≠0 then
        if bNZ : (b:ZMod p)≠0 then
          match elkiesReturn p step.m terms (Nat.size p) step.positive admissible a b aNZ bNZ integerRelation
              (difference p step.ell terms (a:ZMod p) (b:ZMod p) integerRelation)
              (isPython backend) with
          | some trace => some ⟨step.ell,[(trace.val:Int)]⟩
          | none => if ordinary then
              match SEAUnitGuardedAtkin59.guardedDegree p step.ell terms admissible (a:ZMod p) (b:ZMod p) integerRelation with
              | some order => some ⟨step.ell,candidateInts step.ell p order⟩
              | none => none
            else none
        else none
      else none
    else none
  else none

theorem fast_some_contains (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (integerRelation ordinary : Bool) (step : Auxiliary p) (observed : Observation)
    (returned : fast backend p terms a b integerRelation ordinary step=some observed) :
    observed.ell=step.ell ∧ actualTrace p a b%observed.ell∈observed.candidates := by
  classical
  let _ : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  let _ : Fact (Nat.Prime (2*step.m+1)) := ⟨step.prime⟩
  let _ : NeZero step.ell := ⟨by dsimp only [Auxiliary.ell]; omega⟩
  have : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic := by
    change (QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic
    infer_instance
  unfold fast at returned
  split at returned
  next admissible =>
    split at returned
    next boundary =>
      split at returned
      next aNZ =>
        split at returned
        next bNZ =>
          cases traceReturned : elkiesReturn p step.m terms (Nat.size p) step.positive admissible a b aNZ bNZ integerRelation
              (difference p step.ell terms (a:ZMod p) (b:ZMod p) integerRelation)
              (isPython backend) with
          | some trace =>
            simp only [traceReturned] at returned
            have valueEq := elkies_return_some_actual p step.m terms (Nat.size p) step.positive admissible a b aNZ bNZ integerRelation
              (difference p step.ell terms (a:ZMod p) (b:ZMod p) integerRelation)
              (isPython backend) trace traceReturned
            have same := Option.some.inj returned
            subst observed
            refine ⟨rfl,?_⟩
            simp only [List.mem_singleton,valueEq,trace_val,Auxiliary.ell]
          | none =>
            simp only [traceReturned] at returned
            by_cases enabled : ordinary=true
            · simp only [enabled,ite_true] at returned
              cases orderReturned : SEAUnitGuardedAtkin59.guardedDegree p step.ell terms admissible (a:ZMod p) (b:ZMod p) integerRelation with
              | some order =>
                rw [orderReturned] at returned
                have member := SEAUnitGuardedAtkin59.guarded_degree_retains_actual_trace p step.ell terms
                  (by have := step.positive; dsimp only [Auxiliary.ell]; omega) admissible (a:ZMod p) (b:ZMod p) aNZ bNZ
                  integerRelation order orderReturned
                have actual : (SchoofTorsionRing.shortCurve (a:ZMod p) (b:ZMod p)).frobeniusTrace=actualTrace p a b := by
                  simp only [actualTrace,WeierstrassCurve.frobeniusTrace_eq_card_point,Nat.card_zmod]
                  rfl
                rw [actual] at member
                simp only [Nat.card_zmod] at member
                have same := Option.some.inj returned
                subst observed
                exact ⟨rfl,candidate_ints_contains step.ell p order (actualTrace p a b) member⟩
              | none => simp only [orderReturned] at returned; contradiction
            · simp only [enabled] at returned; contradiction
        next rejected => contradiction
      next rejected => contradiction
    next rejected => contradiction
  next rejected => contradiction

noncomputable def exactObservation (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (step : Auxiliary p) : Option Observation := do
  let (value,_,_) ← residue (K := Ω p) backend p a b large step
  some ⟨step.ell,[(value:Int)]⟩

theorem exact_observation_completes (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (step : Auxiliary p) :
    exactObservation backend p a b large step=some ⟨step.ell,[actualTrace p a b%(step.ell:Int)]⟩ := by
  obtain ⟨attempts,tests,returned,_,_⟩ := residue_correct (K := Ω p) backend p a b large step
  rw [exactObservation,returned]
  have positive : (0:Int)<step.ell := by dsimp only [Auxiliary.ell]; omega
  change some (⟨step.ell,[((actualTrace p a b%(step.ell:Int)).toNat:Int)]⟩:Observation)=_
  rw [Int.toNat_of_nonneg (Int.emod_nonneg _ (ne_of_gt positive))]

noncomputable def observe (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation ordinary : Bool) (step : Auxiliary p) : Option Observation :=
  (fast backend p terms a b integerRelation ordinary step).orElse fun _ => exactObservation backend p a b large step

theorem observation_completes (backend : Backend) (p terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (a b : Int) [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (large : 3<p) (integerRelation ordinary : Bool) (step : Auxiliary p) :
    ∃ observed, observe backend p terms a b large integerRelation ordinary step=some observed ∧
      observed.ell=step.ell ∧ actualTrace p a b%observed.ell∈observed.candidates := by
  cases returned : fast backend p terms a b integerRelation ordinary step with
  | none =>
    refine ⟨⟨step.ell,[actualTrace p a b%(step.ell:Int)]⟩,?_,rfl,by simp⟩
    simp only [observe,returned,Option.orElse_none,exact_observation_completes]
  | some observed =>
    obtain ⟨ellEq,contains⟩ := fast_some_contains backend p terms a b integerRelation ordinary step observed returned
    exact ⟨observed,by simp only [observe,returned,Option.orElse_some],ellEq,contains⟩

end Cryptopals.SEAFastObservation59
