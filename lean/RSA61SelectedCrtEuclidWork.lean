import RSA61CrtEuclidCoreWork
import RSA61CandidateWidth
import GeneratedRSA61SelectedReconstruction

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the generalized-CRT Euclid core charge for the
selected nine-factor predecessor lists. -/
namespace Cryptopals.RSA61SelectedCrtEuclidWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedReconstruction
open RSA61CandidateWidth
open RSA61CrtEuclidCoreWork

theorem records_for_source_eq (exponent : Nat) (factors : List Nat) :
    recordsFor exponent factors =
      FactoredPowerReconstruction.recordsFor exponent factors := rfl

theorem left_core_work_le (pair : Prod Nat Nat)
    (found : firstP = some pair) (exponent : Nat) :
    (foldCore (recordsFor exponent (factorList baseP pair)) (0, 1)).2 <=
      9 * 119423176 := by
  have inside : pair ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using found)
  have width := p_scan_candidate_lt pair inside
  have prime := admitted_prime baseP pair 5 (firstP_sound pair found)
  have periodPositive : 0 < candidate baseP pair - 1 :=
    Nat.sub_pos_of_lt prime.one_lt
  have periodBound : candidate baseP pair - 1 < 2 ^ 128 := by omega
  have valid := admitted_factor_valid baseP pair 5 (firstP_sound pair found)
  have work := records_core_work_le exponent
    (candidate baseP pair - 1) (factorList baseP pair)
    periodPositive periodBound valid
  have count : (factorList baseP pair).length = 9 := by
    simp [factorList, baseP_value]
  rw [count] at work
  exact work

theorem right_core_work_le (pair : Prod Nat Nat)
    (found : firstQ = some pair) (exponent : Nat) :
    (foldCore (recordsFor exponent (factorList baseQ pair)) (0, 1)).2 <=
      9 * 119423176 := by
  have inside : pair ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using found)
  have width := q_scan_candidate_lt pair inside
  have prime := admitted_prime baseQ pair 2 (firstQ_sound pair found)
  have periodPositive : 0 < candidate baseQ pair - 1 :=
    Nat.sub_pos_of_lt prime.one_lt
  have periodBound : candidate baseQ pair - 1 < 2 ^ 128 := by omega
  have valid := admitted_factor_valid baseQ pair 2 (firstQ_sound pair found)
  have work := records_core_work_le exponent
    (candidate baseQ pair - 1) (factorList baseQ pair)
    periodPositive periodBound valid
  have count : (factorList baseQ pair).length = 9 := by
    simp [factorList, baseQ_value]
  rw [count] at work
  exact work

theorem both_local_core_work_le (pairP pairQ : Prod Nat Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    (leftExponent rightExponent : Nat) :
    (foldCore (recordsFor leftExponent (factorList baseP pairP)) (0, 1)).2 +
    (foldCore (recordsFor rightExponent (factorList baseQ pairQ)) (0, 1)).2 <=
      2149617168 := by
  have left := left_core_work_le pairP foundP leftExponent
  have right := right_core_work_le pairQ foundQ rightExponent
  omega


theorem all_crt_core_work_le (pairP pairQ : Prod Nat Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    (leftExponent rightExponent : Nat) :
    (foldCore (recordsFor leftExponent (factorList baseP pairP)) (0, 1)).2 +
    (foldCore (recordsFor rightExponent (factorList baseQ pairQ)) (0, 1)).2 +
    (foldCore [((leftExponent : Int), candidate baseP pairP - 1),
      ((rightExponent : Int), candidate baseQ pairQ - 1)] (0, 1)).2 <=
      2388463520 := by
  have localWork := both_local_core_work_le pairP pairQ
    foundP foundQ leftExponent rightExponent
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
  have cross := two_record_core_work_le
    ((leftExponent : Int), candidate baseP pairP - 1)
    ((rightExponent : Int), candidate baseQ pairQ - 1)
    pPositive qPositive pBound qBound
  omega

end Cryptopals.RSA61SelectedCrtEuclidWork
