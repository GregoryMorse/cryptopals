import SEAAtkinCandidatePublicMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete finite output and the parent-facing trace-retention theorem.
This is a deterministic arithmetic statement, not a claim about the
availability of an optional SEA fast path or whole-challenge randomness. -/
namespace Cryptopals.SEAAtkinCandidateCompleteness

open SEAAtkinCandidatePublicMeaning

theorem exact_field_set (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) :
    (values.map (fun trace : Nat => (trace : ZMod ell))).toFinset=
      SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  apply Finset.ext
  intro trace
  constructor
  · intro selected
    have mapped : trace∈values.map (fun representative : Nat => (representative : ZMod ell)) := List.mem_toFinset.mp selected
    obtain ⟨representative,member,same⟩ := List.mem_map.mp mapped
    rw [←same]
    exact ((returned_membership host ell determinant order values returned representative).mp member).2
  · intro member
    apply List.mem_toFinset.mpr
    exact List.mem_map.mpr ⟨trace.val,(returned_field_membership host ell determinant order values returned trace).mpr member,
      ZMod.natCast_zmod_val trace⟩

theorem empty_iff (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) :
    values=[] ↔ SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order=∅ := by
  constructor
  · intro empty
    rw [←exact_field_set host ell determinant order values returned,empty]
    rfl
  · intro empty
    have mapped := (exact_field_set host ell determinant order values returned).trans empty
    have noMapped := (List.toFinset_eq_empty_iff _).mp mapped
    have length := congrArg List.length noMapped
    simp only [List.length_map,List.length_nil] at length
    exact List.length_eq_zero_iff.mp length

theorem actual_trace_retained (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values)
    (a b c d : ZMod ell) (sameDeterminant : a*d-b*c=(determinant : ZMod ell))
    (nonsquare : ¬IsSquare ((a+d)^2-4*(a*d-b*c)))
    (projectiveOrder : SEAAtkinCompanion.HasProjectiveOrder (SEAAtkinCompanion.matrix a b c d) order) :
    (a+d).val∈values ∧ (-(a+d)).val∈values ∧ values≠[] := by
  have valid := returned_valid host ell determinant order values returned
  have nonzero : a*d-b*c≠0 := by rw [sameDeterminant]; exact determinant_nonzero ell determinant order valid
  have candidate := SEAAtkinCandidateScan.actual_trace_is_candidate ell a b c d order nonsquare nonzero projectiveOrder
  rw [sameDeterminant] at candidate
  have member := (returned_field_membership host ell determinant order values returned (a+d)).mpr candidate
  refine ⟨member,(returned_both_signs host ell determinant order values returned (a+d)).mpr member,?_⟩
  intro empty
  rw [empty] at member
  cases member

theorem valid_original_counts (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (valid : SEAAtkinCandidateHeaderWork.Valid ell determinant order) :
    (SEAAtkinCandidateTraversalMeaning.compute host ell (SEAFieldScalarWork.normalize host ell determinant) order).rows=ell ∧
    (SEAAtkinCandidateTraversalMeaning.compute host ell (SEAFieldScalarWork.normalize host ell determinant) order).matrixCalls≤ell*order.size ∧
    (SEAAtkinCandidateTraversalMeaning.compute host ell (SEAFieldScalarWork.normalize host ell determinant) order).properChecks≤ell*(order.size-1) ∧
    order≤ell+1 := by
  unfold SEAAtkinCandidateHeaderWork.Valid at valid
  have counts := SEAAtkinCandidateTraversalMeaning.complete_counts host ell
    (SEAFieldScalarWork.normalize host ell determinant) order (by omega)
  exact ⟨counts.1,counts.2.1,counts.2.2,Nat.le_of_dvd (by omega) (Nat.dvd_of_mod_eq_zero valid.2.2.2.2)⟩

end Cryptopals.SEAAtkinCandidateCompleteness
