import RSA61DirectResidueCollect
import RSA61CandidateWidth
import RSA61FullSearchBitWork

set_option autoImplicit false
set_option Elab.async false

/-! The selected two-band factor lists have nine entries each. -/
namespace Cryptopals.RSA61SelectedResidueWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedGcd
open RSA61CandidateWidth
open RSA61DirectResidueCollect
open RSA61FullSearchBitWork
open RSA61FindBitWork

theorem selected_left_work_le (pair : Nat × Nat)
    (found : firstP = some pair) [NeZero (candidate baseP pair)]
    (base target : (ZMod (candidate baseP pair))ˣ) :
    (collectBits (candidate baseP pair) base target
      (candidate baseP pair - 1) (factorList baseP pair)).2 ≤
      9 * 7686264000000 := by
  have inside : pair ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using found)
  have width := p_scan_candidate_lt pair inside
  have prime := admitted_prime baseP pair 5 (firstP_sound pair found)
  have positive : 0 < candidate baseP pair :=
    lt_of_lt_of_le (by omega : 0 < 2) prime.two_le
  have periodWidth : candidate baseP pair - 1 < 2 ^ 128 := by omega
  have factors : ∀ factor ∈ factorList baseP pair, factor < 60001 := by
    intro factor member
    change factor ∈ 2 :: oddFactors baseP pair at member
    rcases List.mem_cons.mp member with head | tail
    · subst factor
      omega
    · exact (selectedP_odd_factors_range pair found factor tail).2.trans_le (by omega)
  have work := collect_bits_work_le (candidate baseP pair) base target
    (candidate baseP pair - 1) (factorList baseP pair)
    positive width periodWidth factors
  have count : (factorList baseP pair).length = 9 := by
    simp [factorList, baseP_value]
  rw [count] at work
  exact work

theorem selected_right_work_le (pair : Nat × Nat)
    (found : firstQ = some pair) [NeZero (candidate baseQ pair)]
    (base target : (ZMod (candidate baseQ pair))ˣ) :
    (collectBits (candidate baseQ pair) base target
      (candidate baseQ pair - 1) (factorList baseQ pair)).2 ≤
      9 * 7686264000000 := by
  have inside : pair ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using found)
  have width := q_scan_candidate_lt pair inside
  have prime := admitted_prime baseQ pair 2 (firstQ_sound pair found)
  have positive : 0 < candidate baseQ pair :=
    lt_of_lt_of_le (by omega : 0 < 2) prime.two_le
  have periodWidth : candidate baseQ pair - 1 < 2 ^ 128 := by omega
  have factors : ∀ factor ∈ factorList baseQ pair, factor < 60001 := by
    intro factor member
    change factor ∈ 2 :: oddFactors baseQ pair at member
    rcases List.mem_cons.mp member with head | tail
    · subst factor
      omega
    · exact (selectedQ_odd_factors_range pair found factor tail).2.trans_le (by omega)
  have work := collect_bits_work_le (candidate baseQ pair) base target
    (candidate baseQ pair - 1) (factorList baseQ pair)
    positive width periodWidth factors
  have count : (factorList baseQ pair).length = 9 := by
    simp [factorList, baseQ_value]
  rw [count] at work
  exact work

theorem selected_pair_work_le (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    [NeZero (candidate baseP pairP)] [NeZero (candidate baseQ pairQ)]
    (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
    (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ) :
    (collectBits (candidate baseP pairP) leftBase leftTarget
      (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
    (collectBits (candidate baseQ pairQ) rightBase rightTarget
      (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
      138352752000000 := by
  have left := selected_left_work_le pairP foundP leftBase leftTarget
  have right := selected_right_work_le pairQ foundQ rightBase rightTarget
  omega

theorem search_and_local_work_le (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    [NeZero (candidate baseP pairP)] [NeZero (candidate baseQ pairQ)]
    (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
    (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ) :
    (fullSearch baseP poolP 5).2 + (fullSearch baseQ poolQ 2).2 +
      sieveBitWork + sieveAdministration +
      (collectBits (candidate baseP pairP) leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
      (collectBits (candidate baseQ pairQ) rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
      8103408434378260 := by
  have search := search_phase_bit_work_le
  have localStage := selected_pair_work_le pairP pairQ foundP foundQ
    leftBase leftTarget rightBase rightTarget
  omega

end Cryptopals.RSA61SelectedResidueWork
