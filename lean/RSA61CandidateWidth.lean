import GeneratedRSA61SelectedGcd
import Mathlib.Tactic.Ring

set_option autoImplicit false
set_option Elab.async false

/-! Every candidate produced by either finite band scan fits under
2^128, including candidates rejected by later admission tests. -/
namespace Cryptopals.RSA61CandidateWidth

open GeneratedRSA61Search
open GeneratedRSA61SelectedGcd

theorem candidate_normal_form (base : List Nat) (pair : Nat × Nat) :
    candidate base pair = 2 * base.prod * (pair.1 * pair.2) + 1 := by
  simp [candidate, List.prod_append]
  ring

theorem candidate_le_cap (base : List Nat) (pair : Nat × Nat)
    (first : pair.1 ≤ 60000) (second : pair.2 ≤ 60000) :
    candidate base pair ≤ 2 * base.prod * (60000 * 60000) + 1 := by
  rw [candidate_normal_form]
  have pairs := Nat.mul_le_mul first second
  exact Nat.add_le_add_right (Nat.mul_le_mul_left (2 * base.prod) pairs) 1

theorem baseP_cap :
    2 * baseP.prod * (60000 * 60000) + 1 < 2 ^ 128 := by
  rw [baseP_value]
  decide

theorem baseQ_cap :
    2 * baseQ.prod * (60000 * 60000) + 1 < 2 ^ 128 := by
  rw [baseQ_value]
  decide

theorem p_scan_candidate_lt (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    candidate baseP pair < 2 ^ 128 := by
  obtain ⟨_, firstUpper, _, secondUpper⟩ :=
    pair_scan_ranges 57500 1001 pair inside
  exact (candidate_le_cap baseP pair (by omega) (by omega)).trans_lt baseP_cap

theorem q_scan_candidate_lt (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    candidate baseQ pair < 2 ^ 128 := by
  obtain ⟨_, firstUpper, _, secondUpper⟩ :=
    pair_scan_ranges 59000 1001 pair inside
  exact (candidate_le_cap baseQ pair (by omega) (by omega)).trans_lt baseQ_cap

end Cryptopals.RSA61CandidateWidth
