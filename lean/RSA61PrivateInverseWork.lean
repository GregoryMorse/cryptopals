import EuclidInverseWork
import GeneratedRSA61SearchAdmission
import RSA61CandidateWidth
import GeneratedRSA61CrossCrt

set_option autoImplicit false
set_option Elab.async false

/-! A bit-position price for the handwritten private-exponent Euclid loop.
The two selected candidate primes have 128-bit width, so their common
predecessor period has at most 256 bits. The selected public exponent is
canonical modulo that period; the theorem also applies to any such exponent. -/
namespace Cryptopals.RSA61PrivateInverseWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61CandidateWidth
open EuclidInverseWork
open GeneratedRSA61CrossCrt

def period (p q : Nat) : Nat := (p - 1).lcm (q - 1)

theorem period_lt_256 (p q : Nat)
    (pLarge : 1 < p) (qLarge : 1 < q)
    (pWidth : p < 2 ^ 128) (qWidth : q < 2 ^ 128) :
    period p q < 2 ^ 256 := by
  have pPred : p - 1 < 2 ^ 128 := by omega
  have qPred : q - 1 < 2 ^ 128 := by omega
  have periodDvd : period p q ∣ (p - 1) * (q - 1) :=
    Nat.lcm_dvd_mul (p - 1) (q - 1)
  have pPredPositive : 0 < p - 1 := Nat.sub_pos_of_lt pLarge
  have qPredPositive : 0 < q - 1 := Nat.sub_pos_of_lt qLarge
  have productPositive : 0 < (p - 1) * (q - 1) :=
    Nat.mul_pos pPredPositive qPredPositive
  have periodLe : period p q ≤ (p - 1) * (q - 1) :=
    Nat.le_of_dvd productPositive periodDvd
  have first : (p - 1) * (q - 1) < 2 ^ 128 * (q - 1) :=
    Nat.mul_lt_mul_of_pos_right pPred qPredPositive
  have second : 2 ^ 128 * (q - 1) < 2 ^ 128 * 2 ^ 128 :=
    Nat.mul_lt_mul_of_pos_left qPred (by norm_num)
  have power : 2 ^ 128 * 2 ^ 128 = 2 ^ 256 := by
    rw [← pow_add]
  exact periodLe.trans_lt (first.trans (second.trans_eq power))

theorem private_inverse_work_le (p q exponent : Nat)
    (pPrime : p.Prime) (qPrime : q.Prime)
    (pWidth : p < 2 ^ 128) (qWidth : q < 2 ^ 128)
    (exponentBound : exponent < period p q) :
    wrapperCost exponent (period p q) ≤ 810830637 := by
  have periodPositive : 0 < period p q :=
    Nat.lcm_pos (Nat.sub_pos_of_lt pPrime.one_lt)
      (Nat.sub_pos_of_lt qPrime.one_lt)
  have width := period_lt_256 p q pPrime.one_lt qPrime.one_lt pWidth qWidth
  have work := wrapper_cost_bound exponent (period p q) 256
    periodPositive exponentBound.le width
  have numeric : inverseBudget 256 = 810830637 := by
    norm_num [inverseBudget, budget, roundBudget]
  exact work.trans_eq numeric

theorem selected_private_inverse_work_le (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    (exponent : Nat)
    (canonical : exponent < period (candidate baseP pairP) (candidate baseQ pairQ)) :
    wrapperCost exponent
      (period (candidate baseP pairP) (candidate baseQ pairQ)) ≤ 810830637 := by
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have pInside : pairP ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using foundP)
  have qInside : pairQ ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using foundQ)
  exact private_inverse_work_le _ _ exponent pPrime qPrime
    (p_scan_candidate_lt pairP pInside) (q_scan_candidate_lt pairQ qInside)
    canonical

theorem selected_canonical_inverse_cost :
    ∃ (pairP pairQ : Nat × Nat) (exponent : Nat),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      exponent < period (candidate baseP pairP) (candidate baseQ pairQ) ∧
      wrapperCost exponent
        (period (candidate baseP pairP) (candidate baseQ pairQ)) ≤ 810830637 := by
  obtain ⟨pairP, pairQ, leftBase, leftTarget, rightBase, rightTarget,
    leftExponent, rightExponent, output, foundP, foundQ,
    _, _, _, _, _, _, _, _, _, _, _, _, returned, canonical,
    _, _, _, _⟩ := selected_cross_crt_returns
  have exponentBound : output.toNat <
      period (candidate baseP pairP) (candidate baseQ pairQ) := by
    have nonnegative : (output.toNat : Int) = output :=
      Int.toNat_of_nonneg canonical.2.1
    exact_mod_cast (show (output.toNat : Int) <
      (period (candidate baseP pairP) (candidate baseQ pairQ) : Int) by
        simpa only [nonnegative, period] using canonical.2.2)
  exact ⟨pairP, pairQ, output.toNat, foundP, foundQ, exponentBound,
    selected_private_inverse_work_le pairP pairQ foundP foundQ
      output.toNat exponentBound⟩

end Cryptopals.RSA61PrivateInverseWork
