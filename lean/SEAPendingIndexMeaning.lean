import SEAPendingIndexProgram

set_option autoImplicit false
set_option Elab.async false

/-! Complete, unique pending slots and actual stable ordering. The temporary
row index remains linked to its original observation and candidate count;
later in-place refinement can therefore preserve the source slot/modulus. -/
namespace Cryptopals.SEAPendingIndexMeaning

open SEAControllerFallback SEAPendingIndexProgram

theorem tagged_indices (start : Nat) (observations : List Observation) :
    (tagged start observations).map (fun row => row.ell.toNat) =
      ((observations.zipIdx start).filter ambiguous).map Prod.snd := by
  simp only [tagged, List.map_map, Function.comp_def, Int.toNat_natCast]

theorem pending_iff (verified : Bool) (observations : List Observation) (index : Nat) :
    index ∈ indices verified observations ↔
      ∃ item, observations[index]? = some item ∧ 1 < item.candidates.length := by
  constructor
  · intro member
    obtain ⟨row, belongs, same⟩ := List.mem_map.mp member
    have original := (rows_perm verified observations).mem_iff.mp belongs
    obtain ⟨position, item, found, multiple, equal⟩ := (tagged_member observations row).mp original
    subst row
    simp only [Int.toNat_natCast] at same
    subst position
    exact ⟨item, found, multiple⟩
  · rintro ⟨item, found, multiple⟩
    apply List.mem_map.mpr
    refine ⟨⟨index, item.candidates⟩, ?_, by simp⟩
    exact (rows_perm verified observations).mem_iff.mpr
      ((tagged_member observations _).mpr ⟨index, item, found, multiple, rfl⟩)

theorem valid_index (verified : Bool) (observations : List Observation) (index : Nat)
    (member : index ∈ indices verified observations) : index < observations.length := by
  obtain ⟨item, found, _⟩ := (pending_iff verified observations index).mp member
  exact (List.getElem?_eq_some_iff.mp found).1

theorem tagged_increasing (start : Nat) (observations : List Observation) :
    ((tagged start observations).map (fun row => row.ell.toNat)).Pairwise (· < ·) := by
  rw [tagged_indices]
  have selected : List.Sublist ((observations.zipIdx start).filter ambiguous) (observations.zipIdx start) := List.filter_sublist
  have ordered : ((observations.zipIdx start).map Prod.snd).Pairwise (· < ·) := by
    rw [List.zipIdx_map_snd]
    exact List.pairwise_lt_range'
  exact ordered.sublist (selected.map Prod.snd)

theorem no_duplicate_indices (verified : Bool) (observations : List Observation) :
    (indices verified observations).Nodup := by
  have original := (tagged_increasing 0 observations).imp (fun less => Nat.ne_of_lt less)
  have same := (rows_perm verified observations).map (fun row => row.ell.toNat)
  exact same.nodup_iff.mpr original

theorem unchecked_descending (observations : List Observation) :
    SEACrtOrderingWork.Ordered (compute false observations).rows := by
  simpa only [compute, Bool.false_eq_true, ite_false, scan_values] using
    SEACrtOrderingWork.sort_ordered observations.length (tagged 0 observations)

theorem stable_equal_counts (verified : Bool) (observations : List Observation) (count : Nat) :
    SEACrtOrderingWork.atKey count (compute verified observations).rows =
      SEACrtOrderingWork.atKey count (tagged 0 observations) := by
  cases verified with
  | false =>
      simpa only [compute, Bool.false_eq_true, ite_false, scan_values] using
        SEACrtOrderingWork.sort_stable observations.length count (tagged 0 observations)
  | true => simp only [compute, ite_true, scan_values]

theorem row_correspondence (verified : Bool) (observations : List Observation) (row : Observation)
    (member : row ∈ (compute verified observations).rows) :
    ∃ (index : Nat) (item : Observation), observations[index]? = some item ∧
      1 < item.candidates.length ∧ row = (⟨index, item.candidates⟩ : Observation) :=
  (tagged_member observations row).mp ((rows_perm verified observations).mem_iff.mp member)

end Cryptopals.SEAPendingIndexMeaning
