import RSA61CrtStepWork
import RSA61CandidateWidth
import GeneratedRSA61SelectedReconstruction

set_option autoImplicit false
set_option Elab.async false

/-! Full branch-sensitive CRT step price for the selected two-prime
local records and their final generalized-CRT merge. -/
namespace Cryptopals.RSA61SelectedCrtStepWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedReconstruction
open RSA61CandidateWidth
open RSA61CrtEuclidCoreWork
open RSA61CrtStepWork

theorem left_step_work_le (pair : Prod Nat Nat)
    (found : firstP = some pair) (exponent : Nat) :
    (foldStep (recordsFor exponent (factorList baseP pair)) (0, 1)).2 <=
      9 * 132823762 := by
  have inside : pair ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using found)
  have width := p_scan_candidate_lt pair inside
  have prime := admitted_prime baseP pair 5 (firstP_sound pair found)
  have periodPositive : 0 < candidate baseP pair - 1 :=
    Nat.sub_pos_of_lt prime.one_lt
  have periodBound : candidate baseP pair - 1 < 2 ^ 128 := by omega
  have valid := admitted_factor_valid baseP pair 5 (firstP_sound pair found)
  have work := records_step_work_le exponent
    (candidate baseP pair - 1) (factorList baseP pair)
    periodPositive periodBound valid
  have count : (factorList baseP pair).length = 9 := by
    simp [factorList, baseP_value]
  rw [count] at work
  exact work

theorem right_step_work_le (pair : Prod Nat Nat)
    (found : firstQ = some pair) (exponent : Nat) :
    (foldStep (recordsFor exponent (factorList baseQ pair)) (0, 1)).2 <=
      9 * 132823762 := by
  have inside : pair ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using found)
  have width := q_scan_candidate_lt pair inside
  have prime := admitted_prime baseQ pair 2 (firstQ_sound pair found)
  have periodPositive : 0 < candidate baseQ pair - 1 :=
    Nat.sub_pos_of_lt prime.one_lt
  have periodBound : candidate baseQ pair - 1 < 2 ^ 128 := by omega
  have valid := admitted_factor_valid baseQ pair 2 (firstQ_sound pair found)
  have work := records_step_work_le exponent
    (candidate baseQ pair - 1) (factorList baseQ pair)
    periodPositive periodBound valid
  have count : (factorList baseQ pair).length = 9 := by
    simp [factorList, baseQ_value]
  rw [count] at work
  exact work

theorem all_crt_step_work_le (pairP pairQ : Prod Nat Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    (leftExponent rightExponent : Nat)
    (leftBound : leftExponent < candidate baseP pairP - 1)
    (rightBound : rightExponent < candidate baseQ pairQ - 1) :
    (foldStep (recordsFor leftExponent (factorList baseP pairP)) (0, 1)).2 +
    (foldStep (recordsFor rightExponent (factorList baseQ pairQ)) (0, 1)).2 +
    (foldStep [((leftExponent : Int), candidate baseP pairP - 1),
      ((rightExponent : Int), candidate baseQ pairQ - 1)] (0, 1)).2 <=
      2656475240 := by
  have left := left_step_work_le pairP foundP leftExponent
  have right := right_step_work_le pairQ foundQ rightExponent
  have pInside : pairP ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using foundP)
  have qInside : pairQ ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using foundQ)
  have pWidth := p_scan_candidate_lt pairP pInside
  have qWidth := q_scan_candidate_lt pairQ qInside
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have pPositive : 0 < candidate baseP pairP - 1 :=
    Nat.sub_pos_of_lt pPrime.one_lt
  have qPositive : 0 < candidate baseQ pairQ - 1 :=
    Nat.sub_pos_of_lt qPrime.one_lt
  have pBound : candidate baseP pairP - 1 < 2 ^ 128 := by omega
  have qBound : candidate baseQ pairQ - 1 < 2 ^ 128 := by omega
  have leftRange : 0 <= (leftExponent : Int) ∧
      (leftExponent : Int) < (candidate baseP pairP - 1 : Nat) := by
    exact ⟨Nat.cast_nonneg _, by exact_mod_cast leftBound⟩
  have rightRange : 0 <= (rightExponent : Int) ∧
      (rightExponent : Int) < (candidate baseQ pairQ - 1 : Nat) := by
    exact ⟨Nat.cast_nonneg _, by exact_mod_cast rightBound⟩
  have cross := two_record_step_work_le
    ((leftExponent : Int), candidate baseP pairP - 1)
    ((rightExponent : Int), candidate baseQ pairQ - 1)
    pPositive qPositive leftRange rightRange pBound qBound
  omega

end Cryptopals.RSA61SelectedCrtStepWork
