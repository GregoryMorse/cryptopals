import RSA61CrtSignedBounds
import SEACrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Signed arithmetic of the nontrivial generalized-CRT update.
The Euclid gcd/inverse core is priced separately. -/
namespace Cryptopals.RSA61CrtSignedWork

open EuclideanWorkBound
open SchoofCrtStepWork
open SEACrtStepWork
open RSA61CrtSignedBounds

def signedCost (x residue inv : Int) (m n common : Nat) : Nat :=
  let difference := residue - x
  let reduced := n / common
  let quotient := difference / (common : Int)
  divisionCharge m common + divisionCharge n common +
    divisionCharge (m / common) (n / common) +
    charge residue x + 2 * charge difference common +
    charge m reduced +
    arithmeticCost false x m reduced (x + quotient) inv + 100

theorem source_inverse_range (value modulus : Nat) (inv : Int)
    (returned : SubgroupArithmetic57.inverse value modulus = some inv) :
    0 <= inv ∧ inv < (modulus : Int) := by
  unfold SubgroupArithmetic57.inverse at returned
  split at returned
  case isTrue modulusLarge =>
    dsimp only at returned
    split at returned
    case isTrue gcdOne =>
      cases returned
      have positive : (0 : Int) < modulus := by
        exact_mod_cast (by omega : 0 < modulus)
      exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ positive⟩
    case isFalse gcdOther => contradiction
  case isFalse modulusSmall => contradiction

theorem arithmetic_source_value (x residue inv : Int) (m n common : Nat) :
    SEACrtStepWork.arithmetic false x m (n / common)
      (x + (residue - x) / (common : Int)) inv =
    ((x + (m : Int) *
      ((((residue - x) / (common : Int)) * inv) % (n / common : Nat))) %
      (m * (n / common) : Nat), m * (n / common)) := by
  unfold SEACrtStepWork.arithmetic SEAFieldScalarWork.normalize
  have cancel : x + (residue - x) / (common : Int) - x =
      (residue - x) / (common : Int) := by ring
  simp only [Bool.false_eq_true, ite_false, cancel]

theorem source_step_success (x residue inv : Int) (m n common : Nat)
    (nPositive : 0 < n)
    (commonEq : SubgroupArithmetic57.gcdLoop m n = common)
    (compatible : (residue - x) % (common : Int) = 0)
    (reducedLarge : Ne (n / common) 1)
    (inverseReturned : SubgroupArithmetic57.inverse (m / common)
      (n / common) = some inv) :
    SubgroupCrt57.step (x, m) (residue, n) =
      some ((x + (m : Int) *
        ((((residue - x) / (common : Int)) * inv) % (n / common : Nat))) %
        (m * (n / common) : Nat), m * (n / common)) := by
  simp [SubgroupCrt57.step, nPositive.ne', commonEq, compatible,
    reducedLarge, inverseReturned]

theorem signed_cost_le (x residue inv : Int) (m n common : Nat)
    (canonical : SubgroupCrt57.Canonical (x, m))
    (residueRange : 0 <= residue ∧ residue < (n : Int))
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128)
    (commonBound : common < 2 ^ 128)
    (reducedPositive : 0 < n / common)
    (compatible : (residue - x) % (common : Int) = 0)
    (invRange : 0 <= inv ∧ inv < (n / common : Nat)) :
    signedCost x residue inv m n common <= 13400586 := by
  let reduced := n / common
  let quotient := (residue - x) / (common : Int)
  have reducedBound : reduced < 2 ^ 128 :=
    (Nat.div_le_self n common).trans_lt nBound
  have mBits : m.size <= 128 := Nat.size_le.mpr mBound
  have nBits : n.size <= 128 := Nat.size_le.mpr nBound
  have commonBits : common.size <= 128 := Nat.size_le.mpr commonBound
  have reducedBits : reduced.size <= 128 := Nat.size_le.mpr reducedBound
  have xBits : x.natAbs.size <= 128 :=
    canonical_bits x m 128 ⟨canonical.2.1, canonical.2.2⟩ mBits
  have residueBits : residue.natAbs.size <= 128 :=
    canonical_bits residue n 128 residueRange nBits
  have differenceBound : (residue - x).natAbs < 2 ^ 128 :=
    difference_abs_bound x residue (2 ^ 128)
      ⟨canonical.2.1, by exact_mod_cast canonical.2.2.trans (by exact_mod_cast mBound)⟩
      ⟨residueRange.1, by exact_mod_cast residueRange.2.trans (by exact_mod_cast nBound)⟩
  have differenceBits : (residue - x).natAbs.size <= 128 :=
    Nat.size_le.mpr differenceBound
  have quotientBound : quotient.natAbs < 2 ^ 128 :=
    compatible_quotient_abs_bound x residue common (2 ^ 128)
      ⟨canonical.2.1, by exact_mod_cast canonical.2.2.trans (by exact_mod_cast mBound)⟩
      ⟨residueRange.1, by exact_mod_cast residueRange.2.trans (by exact_mod_cast nBound)⟩
      compatible
  have quotientBits : quotient.natAbs.size <= 128 :=
    Nat.size_le.mpr quotientBound
  have shiftedBits : (x + quotient).natAbs.size <= 129 :=
    SEAFieldScalarWork.sum_bits x quotient 128 xBits quotientBits
  have invBits : inv.natAbs.size <= 128 :=
    canonical_bits inv reduced 128 invRange reducedBits
  have divM := division_charge_bound m common 128 mBound commonBound
  have divN := division_charge_bound n common 128 nBound commonBound
  have dividedM : m / common < 2 ^ 128 :=
    (Nat.div_le_self m common).trans_lt mBound
  have divInput := division_charge_bound (m / common) (n / common)
    128 dividedM reducedBound
  have chargeRX := charge_bound residue x 128 residueBits xBits
  have chargeDifference := charge_bound (residue - x) (common : Int) 128
    differenceBits (by simpa only [Int.natAbs_natCast] using commonBits)
  have arithmetic := arithmetic_complete_cost false x m reduced
    (x + quotient) inv canonical.1 reducedPositive 129
    (by omega) (by omega) (by omega) shiftedBits (by omega)
  have arithmeticCap : arithmeticBudget 129 = 13004192 := by
    norm_num [arithmeticBudget]
  change divisionCharge m common + divisionCharge n common +
    divisionCharge (m / common) (n / common) +
    charge residue x + 2 * charge (residue - x) common +
    charge m reduced +
    arithmeticCost false x m reduced (x + quotient) inv + 100 <=
      13400586
  omega


theorem source_step_signed_cost_le (x residue inv : Int) (m n : Nat)
    (canonical : SubgroupCrt57.Canonical (x, m))
    (residueRange : 0 <= residue ∧ residue < (n : Int))
    (nPositive : 0 < n)
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128)
    (compatible : (residue - x) %
      (SubgroupArithmetic57.gcdLoop m n : Int) = 0)
    (inverseReturned : SubgroupArithmetic57.inverse
      (m / SubgroupArithmetic57.gcdLoop m n)
      (n / SubgroupArithmetic57.gcdLoop m n) = some inv) :
    signedCost x residue inv m n
      (SubgroupArithmetic57.gcdLoop m n) <= 13400586 := by
  let common := SubgroupArithmetic57.gcdLoop m n
  have commonEq : common = Nat.gcd m n :=
    SubgroupArithmetic57.gcd_loop_correct m n
  have commonBound : common < 2 ^ 128 := by
    rw [commonEq]
    exact (Nat.gcd_le_right m nPositive).trans_lt nBound
  have reducedPositive : 0 < n / common := by
    rw [commonEq]
    exact Nat.div_gcd_pos_of_pos_right m nPositive
  have invRange := source_inverse_range (m / common)
    (n / common) inv inverseReturned
  exact signed_cost_le x residue inv m n common canonical residueRange
    mBound nBound commonBound reducedPositive compatible invRange

end Cryptopals.RSA61CrtSignedWork
