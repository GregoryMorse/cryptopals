import SEAAtkinCandidatePublicWork

set_option autoImplicit false
set_option Elab.async false

/-! Public closure for every argument and every trace: exact validation,
literal ordered host outputs, complete finite-field membership, both signs
and exact projective order. The prime premise in the field statements is
derived by returned_valid from the actual handwritten entry guard. -/
namespace Cryptopals.SEAAtkinCandidatePublicMeaning

open SEAAtkinCandidatePublicWork SEAAtkinCandidateHeaderWork

attribute [local irreducible] SEAAtkinCandidatePublicWork.ready SEAAtkinCandidateHeaderWork.compute

theorem valid_return (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (valid : Valid ell determinant order) :
    (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=
      some (ready host ell determinant order).values := by
  have accepted := (accepted_iff host ell determinant order).mpr valid
  unfold SEAAtkinCandidatePublicWork.compute
  rw [ite_eq_left accepted]

theorem invalid_return (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (invalid : ¬Valid ell determinant order) :
    (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=none := by
  have rejected : (SEAAtkinCandidateHeaderWork.compute host ell determinant order).accepted≠true :=
    fun accepted => invalid ((accepted_iff host ell determinant order).mp accepted)
  unfold SEAAtkinCandidatePublicWork.compute
  rw [ite_eq_right rejected]

theorem defined_iff (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (SEAAtkinCandidatePublicWork.compute host ell determinant order).values≠none ↔ Valid ell determinant order := by
  by_cases valid : Valid ell determinant order
  · rw [valid_return host ell determinant order valid]
    exact iff_of_true (Option.some_ne_none _) valid
  · rw [invalid_return host ell determinant order valid]
    simp only [ne_eq,not_true_eq_false,false_iff]
    exact valid

theorem returned_valid (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) :
    Valid ell determinant order := by
  apply (defined_iff host ell determinant order).mp
  rw [returned]
  exact Option.some_ne_none _

theorem returned_output (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) :
    values=(ready host ell determinant order).values :=
  (Option.some.inj ((valid_return host ell determinant order (returned_valid host ell determinant order values returned)).symm.trans returned)).symm

theorem returned_membership (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) (trace : Nat) :
    trace∈values ↔ trace<ell ∧
      (trace : ZMod ell)∈SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  have valid := returned_valid host ell determinant order values returned
  unfold Valid at valid
  rw [returned_output host ell determinant order values returned,ready_values,
    SEAAtkinCandidateTraversalMeaning.membership host ell (by omega) _ order trace (by omega),
    SEAFieldScalarWork.normalize_field host ell (by omega)]

theorem returned_field_membership (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) (trace : ZMod ell) :
    trace.val∈values ↔ trace∈SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  rw [returned_membership host ell determinant order values returned,ZMod.natCast_zmod_val]
  exact and_iff_right (ZMod.val_lt trace)

theorem returned_both_signs (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) (trace : ZMod ell) :
    (-trace).val∈values ↔ trace.val∈values := by
  rw [returned_field_membership host ell determinant order values returned,
    returned_field_membership host ell determinant order values returned,
    SEAAtkinTraceSign59.neg_mem_candidates_iff]

theorem returned_ordered (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values) :
    values.Pairwise (·<·) ∧ values.Nodup ∧ values.length≤ell := by
  rw [returned_output host ell determinant order values returned,ready_values]
  exact ⟨SEAAtkinCandidateTraversalMeaning.ordered host ell _ order,
    SEAAtkinCandidateTraversalMeaning.nodup host ell _ order,
    SEAAtkinCandidateTraversalMeaning.length_bound host ell _ order⟩

theorem determinant_nonzero (ell : Nat) (determinant : Int) (order : Nat) (valid : Valid ell determinant order) :
    (determinant : ZMod ell)≠0 := by
  intro zero
  exact valid.2.2.1 (Int.emod_eq_zero_of_dvd ((ZMod.intCast_zmod_eq_zero_iff_dvd determinant ell).mp zero))

theorem returned_projective_order (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (determinant : Int)
    (order : Nat) (values : List Nat)
    (returned : (SEAAtkinCandidatePublicWork.compute host ell determinant order).values=some values)
    (trace : Nat) (member : trace∈values) :
    SEAAtkinCompanion.HasProjectiveOrder
      (SEAAtkinCompanion.companion (trace : ZMod ell) (determinant : ZMod ell)) order := by
  have valid := returned_valid host ell determinant order values returned
  unfold Valid at valid
  exact SEAAtkinCandidateScan.candidate_has_projective_order ell (trace : ZMod ell) (determinant : ZMod ell) order
    (by omega) (determinant_nonzero ell determinant order valid)
    ((returned_membership host ell determinant order values returned trace).mp member).2

theorem host_agreement (ell : Nat) (determinant : Int) (order : Nat) :
    (SEAAtkinCandidatePublicWork.compute false ell determinant order).values=
      (SEAAtkinCandidatePublicWork.compute true ell determinant order).values := by
  by_cases valid : Valid ell determinant order
  · let prime : Fact (Nat.Prime ell) := ⟨valid.2.1⟩
    unfold Valid at valid
    rw [valid_return false ell determinant order valid,valid_return true ell determinant order valid,
      ready_values,ready_values,SEAFieldScalarWork.normalization_host_agreement ell (by omega)]
    congr 1
    exact SEAAtkinCandidateTraversalMeaning.host_agreement ell (by omega) _ order (by omega)
  · rw [invalid_return false ell determinant order valid,invalid_return true ell determinant order valid]

end Cryptopals.SEAAtkinCandidatePublicMeaning
