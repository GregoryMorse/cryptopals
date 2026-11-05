import SEAObservationFastWork
import SEAElkiesParentLoopMeaning
import SEAAtkinParentMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Accepted fast observations retain the original curve's actual trace.
Atkin retains its entire canonical signed candidate set, not a guessed
sign or proposed trace. All parent evidence is extracted from the executed
outer return; successful inner calls are not additional public premises. -/
namespace Cryptopals.SEAObservationFastMeaning

open SEAObservationFastProgram SEAEtaNewtonLayout SchoofGeneralFrobenius

attribute [local irreducible] SEAElkiesParentLoopWork.compute SEAAtkinParentProgram.compute
  SEAElkiesParentBoundaryWork.compute SEAObservationFastProgram.compute

theorem elkies_observation (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAElkiesParentLoopWork.Value)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.elkies value))) :
    observation ell (.elkies value) = ⟨ell, [actualTrace p a b % (ell : Int)]⟩ := by
  have source := returned_elkies_source csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned
  have bounded := SEAElkiesParentLoopMeaning.returned_trace_range csharp p ell a b
    integerRelation verification route value source
  have same := SEAElkiesParentLoopMeaning.returned_actual_trace csharp p ell a b
    integerRelation verification route value source
  let nonzero : NeZero ell := ⟨by omega⟩
  have raw : ((value.trace : ZMod ell).val : Int) = (value.trace : Int) := by
    rw [ZMod.val_natCast, Nat.mod_eq_of_lt bounded]
  have congruence := congrArg (fun z : ZMod ell => (z.val : Int)) same
  rw [raw, ZMod.val_intCast] at congruence
  simp only [observation, congruence]

theorem atkin_parent_complete (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAAtkinParentProgram.Restriction)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.atkin value))) :
    SEAAtkinParentMeaning.Complete p ell a b value := by
  have source := returned_atkin_source csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned
  exact SEAAtkinParentMeaning.returned_complete csharp p ell a b integerRelation verification route value source.2.2.2

theorem atkin_candidate_iff (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (a b : Int) (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAAtkinParentProgram.Restriction)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.atkin value))) (candidate : Int) :
    candidate ∈ (observation ell (.atkin value)).candidates ↔
      0 ≤ candidate ∧ candidate < (ell : Int) ∧
        (candidate : ZMod ell) ∈ SEAAtkinCandidateScan.candidates ell (p : ZMod ell) value.order := by
  rcases atkin_parent_complete csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned with
    ⟨_, _, _, _, _, _, _, _, complete⟩
  constructor
  · intro member
    obtain ⟨n, present, rfl⟩ := List.mem_map.mp member
    have result := (complete n).mp present
    refine ⟨by omega, by exact_mod_cast result.1, ?_⟩
    simpa only [Int.cast_natCast] using result.2
  · rintro ⟨lower, upper, member⟩
    have casted : (candidate.toNat : Int) = candidate := Int.toNat_of_nonneg lower
    have bounded : candidate.toNat < ell := by omega
    have reduced : (candidate.toNat : ZMod ell) = (candidate : ZMod ell) := by
      rw [← Int.cast_natCast, casted]
    exact List.mem_map.mpr ⟨candidate.toNat, (complete candidate.toNat).mpr
      ⟨bounded, reduced.symm ▸ member⟩, casted⟩

theorem atkin_original_curve (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAAtkinParentProgram.Restriction)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.atkin value))) :
    (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  have source := (returned_atkin_source csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned).2.2.2
  unfold SEAAtkinParentProgram.compute at source
  dsimp only at source
  split at source
  · cases source
  · cases source
  · rename_i j ready
    exact SEAAtkinParentPreludeMeaning.returned_elliptic csharp p ell a b j ready

theorem atkin_both_signs (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : SEAAtkinParentProgram.Restriction)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some (.atkin value))) :
    actualTrace p a b % (ell : Int) ∈ (observation ell (.atkin value)).candidates ∧
      (-actualTrace p a b) % (ell : Int) ∈ (observation ell (.atkin value)).candidates := by
  rcases atkin_parent_complete csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned with
    ⟨_, prime, _, _, _, _, actual, opposite, _⟩
  let primeFact : Fact (Nat.Prime ell) := ⟨prime⟩
  let elliptic := atkin_original_curve csharp p ell a b integerRelation verification route
    verifyObservations ordinary value returned
  have original : SEAAtkinParentMeaning.trace p a b = actualTrace p a b := by
    simp only [SEAAtkinParentMeaning.trace, actualTrace,
      WeierstrassCurve.frobeniusTrace_eq_card_point, Nat.card_zmod]
    rfl
  rw [original] at actual opposite
  constructor
  · exact List.mem_map.mpr ⟨(actualTrace p a b : ZMod ell).val, actual, by rw [ZMod.val_intCast]⟩
  · refine List.mem_map.mpr ⟨(-(actualTrace p a b : ZMod ell)).val, opposite, ?_⟩
    simpa only [Int.cast_neg] using
      (show ((((-actualTrace p a b : Int) : ZMod ell)).val : Int) =
        (-actualTrace p a b) % (ell : Int) from by rw [ZMod.val_intCast])

theorem returned_observation (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (verifyObservations ordinary : Bool) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route verifyObservations ordinary).result =
      some (some value)) :
    let observed := observation ell value
    observed.ell = (ell : Int) ∧ observed.candidates ≠ [] ∧ observed.candidates.Nodup ∧
      observed.candidates.length ≤ ell ∧
      actualTrace p a b % (ell : Int) ∈ observed.candidates ∧
      ∀ candidate ∈ observed.candidates, 0 ≤ candidate ∧ candidate < (ell : Int) := by
  cases value with
  | elkies value =>
      have source := returned_elkies_source csharp p ell a b integerRelation verification route
        verifyObservations ordinary value returned
      have range := SEAElkiesParentLoopMeaning.returned_trace_range csharp p ell a b
        integerRelation verification route value source
      have positive : (0 : Int) < ell := by omega
      dsimp only
      rw [elkies_observation csharp p ell a b integerRelation verification route
        verifyObservations ordinary value returned]
      refine ⟨rfl, by simp, by simp, ?_, by simp, ?_⟩
      · simp only [List.length_singleton]; omega
      · intro candidate member
        have same := List.mem_singleton.mp member
        rw [same]
        exact ⟨Int.emod_nonneg _ (ne_of_gt positive), Int.emod_lt_of_pos _ positive⟩
  | atkin value =>
      rcases atkin_parent_complete csharp p ell a b integerRelation verification route
        verifyObservations ordinary value returned with
        ⟨_, prime, nonempty, _, distinct, count, _, _, complete⟩
      let primeFact : Fact (Nat.Prime ell) := ⟨prime⟩
      have injective : Function.Injective (fun n : Nat => (n : Int)) := Int.ofNat_injective
      refine ⟨rfl, ?_, List.Nodup.map injective distinct, ?_,
        (atkin_both_signs csharp p ell a b integerRelation verification route
          verifyObservations ordinary value returned).1, ?_⟩
      · intro empty
        exact nonempty (List.map_eq_nil_iff.mp empty)
      · simpa only [observation, List.length_map] using count
      · intro candidate member
        have canonical := (atkin_candidate_iff csharp p ell a b integerRelation verification route
          verifyObservations ordinary value returned candidate).mp member
        exact ⟨canonical.1, canonical.2.1⟩

end Cryptopals.SEAObservationFastMeaning
