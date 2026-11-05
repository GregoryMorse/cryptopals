import SEAAtkinCandidateTraversalWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete ordered output, exact field membership and preservation of
both trace signs. No successful trace or chosen sign is a premise. -/
namespace Cryptopals.SEAAtkinCandidateTraversalMeaning

open SEAAtkinCandidateTraversalWork

def compute (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) : Report :=
  scan host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors (List.range ell)

theorem values_filter (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).values=(List.range ell).filter
      (fun trace => (SEAAtkinCandidateRowWork.compute host ell determinant order trace
        (SEAAtkinDivisorPrograms.compute host order).factors).passed) :=
  SEAAtkinCandidateTraversalWork.values_filter host ell determinant order _ _

theorem membership (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order trace : Nat) (positive : 0<order) :
    trace∈(compute host ell determinant order).values ↔ trace<ell ∧
      (trace : ZMod ell)∈SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  rw [values_filter,List.mem_filter,List.mem_range,SEAAtkinCandidateRowMeaning.accepted_iff host ell large determinant order trace positive]

theorem ordered (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).values.Pairwise (·<·) := by
  rw [values_filter]
  exact (List.pairwise_lt_range (n:=ell)).filter _

theorem nodup (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).values.Nodup := (ordered host ell determinant order).nodup

theorem range_bound (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    ∀ trace∈(compute host ell determinant order).values,trace<ell := by
  rw [values_filter]
  intro trace member
  exact List.mem_range.mp (List.mem_filter.mp member).1

theorem length_bound (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).values.length≤ell := by
  rw [values_filter]
  exact (List.length_filter_le _ _).trans (by rw [List.length_range])

theorem field_membership (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order : Nat) (positive : 0<order) (trace : ZMod ell) :
    trace.val∈(compute host ell determinant order).values ↔
      trace∈SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  rw [membership host ell large determinant order trace.val positive,ZMod.natCast_zmod_val]
  exact and_iff_right (ZMod.val_lt trace)

theorem both_signs (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order : Nat) (positive : 0<order) (trace : ZMod ell) :
    (-trace).val∈(compute host ell determinant order).values ↔
      trace.val∈(compute host ell determinant order).values := by
  rw [field_membership host ell large determinant order positive,
    field_membership host ell large determinant order positive,
    SEAAtkinTraceSign59.neg_mem_candidates_iff]

theorem host_agreement (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order : Nat) (positive : 0<order) :
    (compute false ell determinant order).values=(compute true ell determinant order).values := by
  apply List.Pairwise.eq_of_mem_iff (ordered false ell determinant order) (ordered true ell determinant order)
  intro trace
  rw [membership false ell large determinant order trace positive,membership true ell large determinant order trace positive]

theorem complete_counts (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) (positive : 0<order) :
    (compute host ell determinant order).rows=ell ∧
    (compute host ell determinant order).matrixCalls≤ell*order.size ∧
    (compute host ell determinant order).properChecks≤ell*(order.size-1) := by
  have rows := rows_exact host ell determinant order (SEAAtkinDivisorPrograms.compute host order).factors (List.range ell)
  have calls := call_bounds host ell determinant order positive (List.range ell)
  simp only [List.length_range] at rows calls
  exact ⟨rows,calls⟩

theorem complete_cost (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (canonical : 0≤determinant ∧ determinant<ell) (order : Nat) :
    (compute host ell determinant order).work≤ell*unitBudget ell order+1 := by
  have priced := SEAAtkinCandidateTraversalWork.complete_cost host ell large determinant canonical order (List.range ell)
    (fun _ member => List.mem_range.mp member)
  simpa only [compute,List.length_range] using priced

end Cryptopals.SEAAtkinCandidateTraversalMeaning
