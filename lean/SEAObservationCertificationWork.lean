import SEAObservationCanonicalWork
import SEAControllerCertifiedObservations

set_option autoImplicit false

/-! Complete mathematical certification of one actual observation: the
short-circuit scan, the full successful normalization/distinct pass, and the
corrected singleton on a miss. The independent residue is computed by the
collector's manual Schoof route; no correctness premise about the proposed
fast candidates is needed by this certifier. -/
namespace Cryptopals.SEAObservationCertificationWork

open SEAControllerFallback

structure Report where
  observation : Observation
  kept : Bool
  work : Nat

def compute (csharp : Bool) (ell : Nat) (residue : Int) (candidates : List Int) : Report :=
  let checked := SEAObservationMembershipWork.compute csharp ell residue candidates
  if checked.found then
    let canonical := SEAObservationCanonicalWork.compute csharp ell candidates
    ⟨⟨ell, canonical.values⟩, true, checked.work + canonical.work + 4⟩
  else ⟨⟨ell, [residue]⟩, false, checked.work + 5⟩

def budget (ell inputBits count : Nat) : Nat :=
  SEAObservationMembershipWork.budget ell inputBits count +
    SEAObservationCanonicalWork.budget ell inputBits count + 5

theorem modulus_preserved (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) :
    (compute csharp ell residue candidates).observation.ell = (ell : Int) := by
  unfold compute
  dsimp only
  split <;> rfl

theorem kept_iff (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) :
    (compute csharp ell residue candidates).kept = true ↔
      residue % (ell : Int) ∈ candidates.map (fun c => c % (ell : Int)) := by
  have same : (compute csharp ell residue candidates).kept =
      (SEAObservationMembershipWork.compute csharp ell residue candidates).found := by
    unfold compute
    dsimp only
    split <;> simp_all
  rw [same]
  exact SEAObservationMembershipWork.compute_found csharp ell positive residue candidates

theorem source_refinement (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) :
    (compute csharp ell residue candidates).observation =
      SEAControllerCertifiedObservations.certify (fun _ => residue) ⟨ell, candidates⟩ := by
  have found := SEAObservationMembershipWork.compute_found csharp ell positive residue candidates
  have normalized := SEAObservationCanonicalWork.compute_result csharp ell positive candidates
  unfold compute SEAControllerCertifiedObservations.certify
    SEAControllerCertifiedObservations.canonicalCandidates
  simp only [List.mem_eraseDups]
  split
  · rename_i hit
    have member := found.mp hit
    simp only [member, ite_true, normalized]
  · rename_i miss
    have absent : residue % (ell : Int) ∉ candidates.map (fun c => c % (ell : Int)) := by
      intro member
      exact miss (found.mpr member)
    simp only [absent, ite_false]

theorem contains_actual (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (actual residue : Int) (candidates : List Int) (exact : actual % (ell : Int) = residue) :
    actual % (ell : Int) ∈ (compute csharp ell residue candidates).observation.candidates := by
  rw [source_refinement csharp ell positive]
  exact SEAControllerCertifiedObservations.certify_contains_actual actual
    (fun _ => residue) ⟨ell, candidates⟩ exact

theorem retains_actual (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (actual residue : Int) (candidates : List Int)
    (exact : actual % (ell : Int) = residue % (ell : Int)) :
    Retains actual (compute csharp ell residue candidates).observation := by
  rw [source_refinement csharp ell positive]
  exact SEAControllerCertifiedObservations.certify_retains actual
    (fun _ => residue) ⟨ell, candidates⟩ exact

theorem canonical (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) (hr : 0 ≤ residue ∧ residue < (ell : Int)) :
    ∀ value ∈ (compute csharp ell residue candidates).observation.candidates,
      0 ≤ value ∧ value < (ell : Int) := by
  unfold compute
  dsimp only
  split
  · exact SEAObservationCanonicalWork.compute_canonical csharp ell positive candidates
  · intro value member
    have same : value = residue := List.mem_singleton.mp member
    simpa only [same] using hr

theorem nodup (csharp : Bool) (ell : Nat) (residue : Int) (candidates : List Int) :
    (compute csharp ell residue candidates).observation.candidates.Nodup := by
  unfold compute
  dsimp only
  split
  · exact SEAObservationCanonicalWork.compute_nodup csharp ell candidates
  · simp

theorem length_bound (csharp : Bool) (ell : Nat) (residue : Int) (candidates : List Int) :
    (compute csharp ell residue candidates).observation.candidates.length ≤ max candidates.length 1 := by
  have normalized := SEAObservationCanonicalWork.compute_length csharp ell candidates
  unfold compute
  dsimp only
  split
  · exact normalized.trans (Nat.le_max_left _ _)
  · exact Nat.le_max_right _ _

theorem complete_cost (csharp : Bool) (ell inputBits : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) (hr : residue.natAbs.size ≤ inputBits)
    (bounded : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits) :
    (compute csharp ell residue candidates).work ≤ budget ell inputBits candidates.length := by
  have scan := SEAObservationMembershipWork.complete_cost csharp ell inputBits positive residue
    candidates hr bounded
  have second := SEAObservationCanonicalWork.complete_cost csharp ell inputBits positive candidates bounded
  unfold compute budget
  dsimp only
  split <;> dsimp only <;> omega

theorem host_observation_agreement (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) :
    (compute false ell residue candidates).observation =
      (compute true ell residue candidates).observation := by
  rw [source_refinement false ell positive, source_refinement true ell positive]

end Cryptopals.SEAObservationCertificationWork
