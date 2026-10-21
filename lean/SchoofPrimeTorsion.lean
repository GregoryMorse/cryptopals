import SchoofConsecutiveTorsion

/-! Group facts shared by all prime-index division-polynomial certificates. -/
namespace Cryptopals.SchoofPrimeTorsion

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem prime_torsion_small_multiples_nonzero
    {G : Type*} [AddCommGroup G]
    (prime : ℕ) (primeProof : Nat.Prime prime) (P : G)
    (nonzero : P ≠ 0) (killed : prime • P = 0)
    (n : ℕ) (positive : 0 < n) (small : n < prime) :
    n • P ≠ 0 := by
  have orderDvd : addOrderOf P ∣ prime :=
    (addOrderOf_dvd_iff_nsmul_eq_zero).2 killed
  have orderEq : addOrderOf P = prime := by
    rcases (Nat.dvd_prime primeProof).1 orderDvd with one | equal
    · have pZero : P = 0 := by
        have h : 1 • P = 0 :=
          (addOrderOf_dvd_iff_nsmul_eq_zero).1 (by rw [one])
        simpa using h
      exact False.elim (nonzero pZero)
    · exact equal
  intro zero
  have divides : prime ∣ n := by
    rw [← orderEq]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).2 zero
  exact (Nat.not_dvd_of_pos_of_lt positive small) divides

theorem nineteen_torsion_small_multiples_nonzero
    {G : Type*} [AddCommGroup G] (P : G)
    (nonzero : P ≠ 0) (killed : 19 • P = 0)
    (n : ℕ) (positive : 0 < n) (small : n < 19) :
    n • P ≠ 0 :=
  prime_torsion_small_multiples_nonzero 19 (by decide)
    P nonzero killed n positive small

theorem odd_torsion_consecutive_same_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (point : (shortCurve a b).Point)
    (killed : (2 * n + 1) • point = 0) :
    xCoord a b (n • point) = xCoord a b ((n + 1) • point) := by
  have sumZero : n • point + (n + 1) • point = 0 := by
    calc
      n • point + (n + 1) • point = (2 * n + 1) • point := by
        rw [← add_nsmul]
        congr 1
        omega
      _ = 0 := killed
  have opposite : ((n + 1) • point : (shortCurve a b).Point) =
      -(n • point) := eq_neg_of_add_eq_zero_right sumZero
  rw [opposite, xCoord_neg]

end Cryptopals.SchoofPrimeTorsion
