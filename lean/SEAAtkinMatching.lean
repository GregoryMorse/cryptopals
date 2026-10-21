import Mathlib.Tactic
import Mathlib.Algebra.Module.NatInt
import Mathlib.GroupTheory.OrderOfElement

/-! Signed two-list reconstruction. The second CRT list must include both
representatives r and r-m₂. A full-point group match preserves the true trace
without assuming the chosen point generates the curve group. Only uniqueness
inside a proved-complete candidate set permits recovery.
-/
namespace Cryptopals.SEAAtkinMatching

theorem signed_lift_range (modulus m₁ m₂ bound base left right trace : Int)
    (modulusPositive : 0 < modulus) (firstPositive : 0 < m₁) (secondPositive : 0 < m₂)
    (baseRange : 0 ≤ base ∧ base < modulus)
    (centered : -m₁ < 2*left ∧ 2*left < m₁)
    (wide : 2*bound < modulus*m₁*m₂)
    (traceRange : -bound ≤ trace ∧ trace ≤ bound)
    (recombined : trace = base+modulus*(m₂*left+m₁*right)) :
    -m₂ ≤ right ∧ right < m₂ := by
  have firstAtLeastOne : 1 ≤ m₁ := by omega
  have secondAtLeastOne : 1 ≤ m₂ := by omega
  have baseUpper : base ≤ modulus-1 := by omega
  have firstProduct := mul_le_mul_of_nonneg_left firstAtLeastOne (le_of_lt modulusPositive)
  have secondProduct := mul_le_mul_of_nonneg_left secondAtLeastOne (le_of_lt modulusPositive)
  constructor
  · by_contra failed
    have rightUpper : right ≤ -m₂-1 := by omega
    have leftUpper : 2*left ≤ m₁-1 := by omega
    have first := mul_le_mul_of_nonneg_left leftUpper
      (show 0 ≤ modulus*m₂ by positivity)
    have second := mul_le_mul_of_nonneg_left rightUpper
      (show 0 ≤ 2*modulus*m₁ by positivity)
    nlinarith [first, second]
  · by_contra failed
    have rightLower : m₂ ≤ right := by omega
    have leftLower : -m₁+1 ≤ 2*left := by omega
    have first := mul_le_mul_of_nonneg_left leftLower
      (show 0 ≤ modulus*m₂ by positivity)
    have second := mul_le_mul_of_nonneg_left rightLower
      (show 0 ≤ 2*modulus*m₁ by positivity)
    nlinarith [first, second]

theorem two_representatives_cover (modulus value : Int)
    (lower : -modulus ≤ value) (upper : value < modulus) :
    value = value % modulus ∨ value = value % modulus - modulus := by
  by_cases nonnegative : 0 ≤ value
  · left
    exact (Int.emod_eq_of_lt nonnegative upper).symm
  · right
    have shiftedNonnegative : 0 ≤ value+modulus := by omega
    have shiftedUpper : value+modulus < modulus := by omega
    have unchanged : (value+modulus) % modulus = value % modulus := by
      simp
    rw [Int.emod_eq_of_lt shiftedNonnegative shiftedUpper] at unchanged
    omega

theorem group_match_iff_annihilation {G : Type*} [AddCommGroup G]
    (point : G) (p base modulus m₁ m₂ left right : Int) :
    (p+1-base) • point - left • ((modulus*m₂) • point) =
        right • ((modulus*m₁) • point) ↔
      (p+1-(base+modulus*(m₂*left+m₁*right))) • point = 0 := by
  have identity : (p+1-base) • point - left • ((modulus*m₂) • point) -
      right • ((modulus*m₁) • point) =
      (p+1-(base+modulus*(m₂*left+m₁*right))) • point := by
    simp only [← mul_zsmul]
    rw [← sub_smul, ← sub_smul]
    congr 1
    ring
  rw [← sub_eq_zero, identity]

noncomputable def matchingTraces {G : Type*} [AddCommGroup G]
    (candidates : Finset Int) (p : Int) (point : G) : Finset Int := by
  classical
  exact candidates.filter (fun trace => (p+1-trace) • point = 0)

theorem singleton_match_recovers {G : Type*} [AddCommGroup G]
    (candidates : Finset Int) (p actual recovered : Int) (point : G)
    (complete : actual ∈ candidates) (actualKilled : (p+1-actual) • point = 0)
    (single : matchingTraces candidates p point = {recovered}) :
    actual = recovered := by
  classical
  have kept : actual ∈ matchingTraces candidates p point := by
    simp [matchingTraces, complete, actualKilled]
  rw [single] at kept
  simpa using kept

theorem singleton_match_recovers_cardinality {G : Type*} [AddCommGroup G]
    (candidates : Finset Int) (p recovered : Int) (point : G)
    (complete : p+1-(Nat.card G : Int) ∈ candidates)
    (single : matchingTraces candidates p point = {recovered}) :
    p+1-recovered = (Nat.card G : Int) := by
  have scalar : p+1-(p+1-(Nat.card G : Int)) = (Nat.card G : Int) := by ring
  have killed : (p+1-(p+1-(Nat.card G : Int))) • point = 0 := by
    rw [scalar, natCast_zsmul]
    exact card_nsmul_eq_zero'
  have trace := singleton_match_recovers candidates p
    (p+1-(Nat.card G : Int)) recovered point complete killed single
  omega

end Cryptopals.SEAAtkinMatching
