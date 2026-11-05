import SEAAtkinCandidateRowWork
import SEAAtkinDivisorOrderBridge
import SEAAtkinTraceSign59

set_option autoImplicit false
set_option Elab.async false

/-! The reached short-circuit row is exactly the existing complete Atkin
candidate predicate. The factor list here is the executed shrinking
factorization of the order, not a supplied list of allegedly prime factors. -/
namespace Cryptopals.SEAAtkinCandidateRowMeaning

open SEAAtkinCandidateRowWork

theorem accepted_iff (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order trace : Nat) (positive : 0<order) :
    (compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors).passed=true ↔
      (trace : ZMod ell)∈SEAAtkinCandidateScan.candidates ell (determinant : ZMod ell) order := by
  rw [passed_iff,SEAAtkinCandidateLegendreMeaning.discriminant_exact host ell large,
    SEAAtkinDivisorMeaning.all_prime_divisors_iff host order positive,
    SEAAtkinCandidateScan.mem_candidates_iff]
  have matrix := SEAAtkinMatrixGuardMeaning.prime_divisor_transport host ell order (by omega)
    (SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant)
  rw [SEAAtkinMatrixGuardMeaning.companion_field host ell (by omega)] at matrix
  simpa only [Int.cast_natCast] using and_congr_right (fun _ => matrix)

theorem accepted_projective_order (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (nonzero : (determinant : ZMod ell)≠0) (order trace : Nat) (positive : 0<order)
    (accepted : (compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors).passed=true) :
    SEAAtkinCompanion.HasProjectiveOrder
      (SEAAtkinCompanion.companion (trace : ZMod ell) (determinant : ZMod ell)) order :=
  SEAAtkinCandidateScan.candidate_has_projective_order ell (trace : ZMod ell) (determinant : ZMod ell) order positive nonzero
    ((accepted_iff host ell large determinant order trace positive).mp accepted)

theorem host_agreement (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order trace : Nat) (positive : 0<order) :
    (compute false ell determinant order trace (SEAAtkinDivisorPrograms.compute false order).factors).passed=
      (compute true ell determinant order trace (SEAAtkinDivisorPrograms.compute true order).factors).passed := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff false ell large determinant order trace positive,
    accepted_iff true ell large determinant order trace positive]

theorem original_call_bounds (host : Bool) (ell : Nat) (determinant : Int) (order trace : Nat)
    (positive : 0<order) :
    (compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors).properChecks≤order.size-1 ∧
    (compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors).matrixCalls≤order.size := by
  have bounds := call_bounds host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors
  have length := SEAAtkinDivisorCounts.output_bound host order
  have bits := Nat.size_pos.mpr positive
  omega

theorem original_cost (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (canonical : 0≤determinant ∧ determinant<ell) (order trace : Nat) (within : trace<ell) :
    (compute host ell determinant order trace (SEAAtkinDivisorPrograms.compute host order).factors).work≤budget ell order :=
  complete_cost host ell large determinant canonical order trace within _
    (fun q member => SEAAtkinDivisorCounts.factor_bound host order q member)
    ((SEAAtkinDivisorCounts.output_bound host order).trans (by omega))

end Cryptopals.SEAAtkinCandidateRowMeaning
