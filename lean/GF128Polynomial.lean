import Mathlib.Algebra.Field.ZMod
import Mathlib.Algebra.Polynomial.Basic
import Mathlib.Algebra.Polynomial.Coeff
import Mathlib.RingTheory.Coprime.Basic
import Mathlib.Tactic.ComputeDegree
import Mathlib.Tactic.LinearCombination
import GF128Bit

/-! Interpret polynomial-bit vectors as elements of F₂[X]. -/
namespace Cryptopals.GF128Polynomial

open Polynomial

def bitCoeff (bit : Bool) : ZMod 2 := if bit then 1 else 0

noncomputable def denote (word : GF128Bit.Wide) : Polynomial (ZMod 2) :=
  ∑ index ∈ Finset.range 256,
    Polynomial.monomial index (bitCoeff (word.getLsbD index))

theorem bitCoeff_xor (left right : Bool) :
    bitCoeff (left ^^ right) = bitCoeff left + bitCoeff right := by
  cases left <;> cases right <;> decide

theorem denote_xor (left right : GF128Bit.Wide) :
    denote (left ^^^ right) = denote left + denote right := by
  unfold denote
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro index _
  rw [BitVec.getLsbD_xor, bitCoeff_xor]
  exact (Polynomial.monomial index).map_add _ _

theorem denote_zero : denote (0 : GF128Bit.Wide) = 0 := by
  simp [denote, bitCoeff]

theorem denote_one : denote (1 : GF128Bit.Wide) = 1 := by
  simp [denote, bitCoeff]
  rw [Finset.sum_eq_single 0]
  · simp
  · intro index _ nonzero
    simp [nonzero]
  · simp

theorem coeff_denote (word : GF128Bit.Wide) (index : Nat) :
    (denote word).coeff index =
      if index < 256 then bitCoeff (word.getLsbD index) else 0 := by
  simp [denote, Polynomial.coeff_monomial]

theorem denote_shift_left_one (word : GF128Bit.Wide)
    (noOverflow : word.getLsbD 255 = false) :
    denote (word <<< 1) = X * denote word := by
  apply Polynomial.ext
  intro index
  cases index with
  | zero =>
      simp [coeff_denote, bitCoeff]
  | succ index =>
      rw [Polynomial.coeff_X_mul, coeff_denote, coeff_denote]
      by_cases inside : index < 255
      · have shifted : index + 1 < 256 := by omega
        have inRange : index < 256 := by omega
        simp only [BitVec.getLsbD_shiftLeft]
        simp [shifted, inRange, bitCoeff]
      · by_cases last : index = 255
        · subst index
          have top : word[255] = false := by
            rw [BitVec.getLsbD_eq_getElem (by decide : 255 < 256)] at noOverflow
            exact noOverflow
          simp [top, bitCoeff]
        · have outside : 256 ≤ index := by omega
          simp [show ¬index + 1 < 256 by omega,
            show ¬index < 256 by omega]

theorem denote_single_bit (index : Nat) (inside : index < 256) :
    denote ((1 : GF128Bit.Wide) <<< index) = X ^ index := by
  induction index with
  | zero => simpa using denote_one
  | succ index ih =>
      have prev : index < 256 := by omega
      have beforeTop : index < 255 := by omega
      have noOverflow : ((1 : GF128Bit.Wide) <<< index).getLsbD 255 = false := by
        simp [show 255 - index ≠ 0 by omega, show ¬255 < index by omega]
      rw [BitVec.shiftLeft_add, denote_shift_left_one _ noOverflow, ih prev]
      simp [pow_succ, mul_comm]

theorem denote_selected (bit : Bool) (word : GF128Bit.Wide) :
    denote (if bit then word else 0) = if bit then denote word else 0 := by
  cases bit with
  | false => exact denote_zero
  | true => rfl

theorem denote_accumulate (result left : GF128Bit.Wide) (bit : Bool) :
    denote (result ^^^ if bit then left else 0) =
      denote result + if bit then denote left else 0 := by
  rw [denote_xor, denote_selected]

theorem right_reconstruct (right : GF128Bit.Wide) :
    ((right >>> 1) <<< 1) ^^^
      (if right.getLsbD 0 then (1 : GF128Bit.Wide) else 0) = right := by
  ext index
  by_cases zero : index = 0
  · subst index
    cases low : right[0] <;> simp [low]
  · have positive : 0 < index := by omega
    have shiftIndex : 1 + (index - 1) = index := by omega
    have inRange : index < 256 := by omega
    cases low : right[0] <;> simp [zero, shiftIndex, low] <;>
      exact BitVec.getLsbD_eq_getElem inRange

theorem denote_right_decompose (right : GF128Bit.Wide) :
    denote right =
      X * denote (right >>> 1) + Polynomial.C (bitCoeff (right.getLsbD 0)) := by
  have noOverflow : (right >>> 1).getLsbD 255 = false := by simp
  calc
    denote right = denote (((right >>> 1) <<< 1) ^^^
        (if right.getLsbD 0 then (1 : GF128Bit.Wide) else 0)) := by
      rw [right_reconstruct]
    _ = denote ((right >>> 1) <<< 1) +
        denote (if right.getLsbD 0 then (1 : GF128Bit.Wide) else 0) :=
      denote_xor _ _
    _ = X * denote (right >>> 1) +
        Polynomial.C (bitCoeff (right.getLsbD 0)) := by
      rw [denote_shift_left_one _ noOverflow, denote_selected, denote_one]
      cases right.getLsbD 0 <;> simp [bitCoeff]

theorem denote_selected_mul (bit : Bool) (left : GF128Bit.Wide) :
    denote (if bit then left else 0) =
      Polynomial.C (bitCoeff bit) * denote left := by
  cases bit with
  | false => simpa [bitCoeff] using (denote_zero)
  | true => simp [bitCoeff]

theorem carrylessFuel_denote (fuel : Nat) (result left right : GF128Bit.Wide)
    (exhausted : right >>> fuel = 0)
    (noOverflow : ∀ offset < fuel, (left <<< offset).getLsbD 255 = false) :
    denote (GF128Bit.carrylessFuel fuel result left right) =
      denote result + denote left * denote right := by
  induction fuel generalizing result left right with
  | zero =>
      have rightZero : right = 0 := by simpa using exhausted
      subst right
      change denote result = denote result + denote left * denote (0 : GF128Bit.Wide)
      rw [denote_zero, mul_zero, add_zero]
  | succ fuel ih =>
      have head : left.getLsbD 255 = false := by
        simpa using noOverflow 0 (by omega)
      have rest : ∀ offset < fuel,
          ((left <<< 1) <<< offset).getLsbD 255 = false := by
        intro offset smaller
        rw [← BitVec.shiftLeft_add]
        simpa [Nat.add_comm] using noOverflow (offset + 1) (by omega)
      have exhaustedRest : (right >>> 1) >>> fuel = 0 := by
        rw [← BitVec.shiftRight_add]
        simpa [Nat.add_comm] using exhausted
      change denote (GF128Bit.carrylessFuel fuel
          (result ^^^ if right.getLsbD 0 then left else 0)
          (left <<< 1) (right >>> 1)) = _
      rw [ih _ _ _ exhaustedRest rest, denote_xor, denote_selected_mul,
        denote_shift_left_one _ head, denote_right_decompose right]
      ring

def halfRemainder : GF128Bit.Wide :=
  0x61651fea6b5832b944e598a795a299f6

def bezoutU : GF128Bit.Wide :=
  0x9e4af928ddbc838a41a8cafd2c95b018

def bezoutV : GF128Bit.Wide :=
  0x34f319a5fb685836214ec51f73e3547b

def reduction : GF128Bit.Wide := (1 <<< 128) ^^^ 0x87

theorem low_reduction_polynomial :
    denote (0x87 : GF128Bit.Wide) = X ^ 7 + X ^ 2 + X + 1 := by
  calc
    denote (0x87 : GF128Bit.Wide) =
        denote ((((1 : GF128Bit.Wide) <<< 7) ^^^
          ((1 : GF128Bit.Wide) <<< 2)) ^^^
          (((1 : GF128Bit.Wide) <<< 1) ^^^ (1 : GF128Bit.Wide))) := by rfl
    _ = (denote ((1 : GF128Bit.Wide) <<< 7) +
        denote ((1 : GF128Bit.Wide) <<< 2)) +
        (denote ((1 : GF128Bit.Wide) <<< 1) + denote 1) := by
      rw [denote_xor, denote_xor, denote_xor]
    _ = X ^ 7 + X ^ 2 + X + 1 := by
      rw [denote_single_bit 7 (by decide), denote_single_bit 2 (by decide),
        denote_single_bit 1 (by decide), denote_one]
      ring

set_option maxRecDepth 10000 in
theorem reduction_polynomial :
    denote reduction = X ^ 128 + X ^ 7 + X ^ 2 + X + 1 := by
  calc
    denote reduction =
        denote ((1 : GF128Bit.Wide) <<< 128) + denote 0x87 := by
      exact denote_xor _ _
    _ = X ^ 128 + X ^ 7 + X ^ 2 + X + 1 := by
      rw [denote_single_bit 128 (by decide), low_reduction_polynomial]
      ring

def widen (value : GF128Bit.Word) : GF128Bit.Wide := value.setWidth 256

theorem timesX_wide_identity (value : GF128Bit.Word) :
    widen (GF128Bit.timesX value) ^^^
      (if value.getLsbD 127 then reduction else 0) =
    widen value <<< 1 := by
  have maskBits : ∀ index : Fin 256,
      ((0x87 : GF128Bit.Wide).getLsbD index.val ^^
        reduction.getLsbD index.val) = decide (index.val = 128) := by
    decide +kernel
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index inside
  have mask := maskBits ⟨index, inside⟩
  cases carry : value.getLsbD 127 with
  | false =>
      have carryElem : value[127] = false := by
        simpa only [BitVec.getLsbD_eq_getElem (by decide : 127 < 128)] using carry
      by_cases low : index < 128
      · simp [widen, GF128Bit.timesX, carryElem, inside, low]
        rw [BitVec.getLsbD_eq_getElem (by omega : index - 1 < 128)]
      · by_cases boundary : index = 128
        · subst index
          simp [widen, GF128Bit.timesX, carryElem]
        · have high : 128 ≤ index - 1 := by omega
          have out : value.getLsbD (index - 1) = false :=
            BitVec.getLsbD_of_ge _ _ high
          simp [widen, GF128Bit.timesX, carryElem, inside, low, out]
  | true =>
      have carryElem : value[127] = true := by
        simpa only [BitVec.getLsbD_eq_getElem (by decide : 127 < 128)] using carry
      have maskElem : ((135#256)[index] != reduction[index]) =
          decide (index = 128) := by
        have literal : (135#256 : GF128Bit.Wide) = (0x87 : GF128Bit.Wide) := by
          decide +kernel
        simp only [BitVec.getLsbD_eq_getElem inside] at mask
        rw [← literal] at mask
        cases first : (135#256)[index] <;>
          cases second : reduction[index] <;>
            simpa only [first, second] using mask
      simp [widen, GF128Bit.timesX, carryElem, inside]
      rw [maskElem]
      by_cases low : index < 128
      · have previous : index - 1 < 128 := by omega
        simp [low, show index ≠ 128 by omega,
          BitVec.getLsbD_eq_getElem previous]
      · by_cases boundary : index = 128
        · subst index
          simp [carry]
        · have high : 128 ≤ index - 1 := by omega
          have out : value.getLsbD (index - 1) = false :=
            BitVec.getLsbD_of_ge _ _ high
          simp [low, boundary, out]

theorem widen_no_overflow (value : GF128Bit.Word) :
    (widen value).getLsbD 255 = false := by
  simp [widen]

theorem timesX_polynomial (value : GF128Bit.Word) :
    denote (widen (GF128Bit.timesX value)) +
      Polynomial.C (bitCoeff (value.getLsbD 127)) *
        (X ^ 128 + X ^ 7 + X ^ 2 + X + 1) =
    X * denote (widen value) := by
  have identity := congrArg denote (timesX_wide_identity value)
  rw [denote_xor, denote_selected_mul,
    denote_shift_left_one _ (widen_no_overflow value), reduction_polynomial] at identity
  exact identity

theorem widen_xor (left right : GF128Bit.Word) :
    widen (left ^^^ right) = widen left ^^^ widen right := by
  simp [widen]

theorem denote_widen_xor (left right : GF128Bit.Word) :
    denote (widen (left ^^^ right)) =
      denote (widen left) + denote (widen right) := by
  rw [widen_xor, denote_xor]

theorem widen_shift_right (value : GF128Bit.Word) :
    widen (value >>> 1) = widen value >>> 1 := by
  exact BitVec.setWidth_ushiftRight (by decide : 128 ≤ 256)

theorem denote_widen_right_decompose (right : GF128Bit.Word) :
    denote (widen right) =
      X * denote (widen (right >>> 1)) +
        Polynomial.C (bitCoeff (right.getLsbD 0)) := by
  have low : (widen right).getLsbD 0 = right.getLsbD 0 := by
    simp [widen]
  simpa only [widen_shift_right, low] using denote_right_decompose (widen right)

theorem denote_widen_selected (bit : Bool) (value : GF128Bit.Word) :
    denote (widen (GF128Bit.selected bit value)) =
      Polynomial.C (bitCoeff bit) * denote (widen value) := by
  cases bit with
  | false =>
      have zeroWide : widen (0 : GF128Bit.Word) = (0 : GF128Bit.Wide) := by
        simp [widen]
      simp only [GF128Bit.selected, bitCoeff, Bool.false_eq_true,
        ↓reduceIte, zeroWide, denote_zero, map_zero, zero_mul]
  | true => simp [GF128Bit.selected, bitCoeff]

theorem multiplyFuel_denote_mod (fuel : Nat)
    (result left right : GF128Bit.Word)
    (exhausted : right >>> fuel = 0) :
    ∃ quotient : Polynomial (ZMod 2),
      denote (widen (GF128Bit.multiplyFuel fuel result left right)) +
        quotient * denote reduction =
      denote (widen result) + denote (widen left) * denote (widen right) := by
  induction fuel generalizing result left right with
  | zero =>
      have rightZero : right = 0 := by simpa using exhausted
      subst right
      refine ⟨0, ?_⟩
      have zeroWide : widen (0 : GF128Bit.Word) = (0 : GF128Bit.Wide) := by
        simp [widen]
      simp only [GF128Bit.multiplyFuel, zeroWide, denote_zero, mul_zero,
        zero_mul, add_zero]
  | succ fuel ih =>
      have tailExhausted : (right >>> 1) >>> fuel = 0 := by
        rw [← BitVec.shiftRight_add]
        simpa [Nat.add_comm] using exhausted
      obtain ⟨quotient, hypothesis⟩ :=
        ih (result ^^^ GF128Bit.selected (right.getLsbD 0) left)
          (GF128Bit.timesX left) (right >>> 1) tailExhausted
      have step :
          denote (widen (GF128Bit.timesX left)) +
            Polynomial.C (bitCoeff (left.getLsbD 127)) * denote reduction =
          X * denote (widen left) := by
        simpa only [reduction_polynomial] using timesX_polynomial left
      simp only [GF128Bit.multiplyFuel]
      refine ⟨quotient +
        Polynomial.C (bitCoeff (left.getLsbD 127)) *
          denote (widen (right >>> 1)), ?_⟩
      rw [denote_widen_right_decompose right]
      rw [denote_widen_xor, denote_widen_selected] at hypothesis
      linear_combination hypothesis +
        denote (widen (right >>> 1)) * step

theorem multiply_denote_mod (left right : GF128Bit.Word) :
    ∃ quotient : Polynomial (ZMod 2),
      denote (widen (GF128Bit.multiply left right)) +
        quotient * denote reduction =
      denote (widen left) * denote (widen right) := by
  obtain ⟨quotient, identity⟩ :=
    multiplyFuel_denote_mod 128 0 left right
      (GF128Bit.right_shift_128_zero right)
  refine ⟨quotient, ?_⟩
  have zeroWide : widen (0 : GF128Bit.Word) = (0 : GF128Bit.Wide) := by
    simp [widen]
  simpa only [GF128Bit.multiply, zeroWide, denote_zero, zero_add] using identity

theorem denote_widen_two :
    denote (widen (2 : GF128Bit.Word)) = X := by
  have same : widen (2 : GF128Bit.Word) = (2 : GF128Bit.Wide) := by
    decide +kernel
  have twoBit : (2 : GF128Bit.Wide) = (1 <<< 1 : GF128Bit.Wide) := by
    decide +kernel
  calc
    denote (widen (2 : GF128Bit.Word)) = denote (2 : GF128Bit.Wide) :=
      congrArg denote same
    _ = denote ((1 : GF128Bit.Wide) <<< 1) := congrArg denote twoBit
    _ = X := by simpa only [pow_one] using denote_single_bit 1 (by decide)

theorem squareIter_succ (steps : Nat) (value : GF128Bit.Word) :
    GF128Bit.squareIter (steps + 1) value =
      GF128Bit.multiply (GF128Bit.squareIter steps value)
        (GF128Bit.squareIter steps value) := by
  simpa only [GF128Bit.squareIter] using
    GF128Bit.squareIter_add steps 1 value

theorem squareIter_denote_mod (steps : Nat) :
    ∃ quotient : Polynomial (ZMod 2),
      denote (widen (GF128Bit.squareIter steps 2)) +
        quotient * denote reduction = X ^ (2 ^ steps) := by
  induction steps with
  | zero =>
      refine ⟨0, ?_⟩
      simp only [GF128Bit.squareIter, denote_widen_two, pow_zero, pow_one,
        zero_mul, add_zero]
  | succ steps ih =>
      let value := GF128Bit.squareIter steps 2
      obtain ⟨quotient, previous⟩ := ih
      obtain ⟨productQuotient, product⟩ := multiply_denote_mod value value
      refine ⟨productQuotient + quotient ^ 2 * denote reduction, ?_⟩
      rw [show steps + 1 = Nat.succ steps by omega, squareIter_succ]
      have squared := congrArg
        (fun polynomial : Polynomial (ZMod 2) => polynomial ^ 2) previous
      have exponent : (X : Polynomial (ZMod 2)) ^ (2 ^ Nat.succ steps) =
          (X ^ (2 ^ steps)) ^ 2 := by
        simp [pow_succ, pow_mul]
      rw [exponent]
      have twoZero : (2 : Polynomial (ZMod 2)) = 0 := by
        calc
          (2 : Polynomial (ZMod 2)) = Polynomial.C (2 : ZMod 2) := by rfl
          _ = Polynomial.C (0 : ZMod 2) := by congr 1
          _ = 0 := by simp
      linear_combination product + squared -
        (quotient * denote reduction * denote (widen value)) * twoZero

theorem half_frobenius_congruence :
    ∃ quotient : Polynomial (ZMod 2),
      denote halfRemainder + quotient *
        (X ^ 128 + X ^ 7 + X ^ 2 + X + 1) = X ^ (2 ^ 64) := by
  obtain ⟨quotient, identity⟩ := squareIter_denote_mod 64
  have same :
      widen (0x61651fea6b5832b944e598a795a299f6 : GF128Bit.Word) =
        halfRemainder := by decide +kernel
  rw [GF128Bit.half_frobenius_vector, same,
    reduction_polynomial] at identity
  exact ⟨quotient, identity⟩

theorem full_frobenius_congruence :
    ∃ quotient : Polynomial (ZMod 2),
      X ^ (2 ^ 128) = X + quotient *
        (X ^ 128 + X ^ 7 + X ^ 2 + X + 1) := by
  obtain ⟨quotient, identity⟩ := squareIter_denote_mod 128
  rw [GF128Bit.full_frobenius_vector, denote_widen_two,
    reduction_polynomial] at identity
  exact ⟨quotient, identity.symm⟩

noncomputable def modulus : Polynomial (ZMod 2) := X ^ 128 + X ^ 7 + X ^ 2 + X + 1

theorem modulus_natDegree : modulus.natDegree = 128 := by
  unfold modulus
  compute_degree!

theorem modulus_monic : modulus.Monic := by
  unfold modulus
  monicity!

theorem modulus_ne_zero : modulus ≠ 0 := modulus_monic.ne_zero

theorem modulus_not_isUnit : ¬IsUnit modulus := by
  intro unit
  have degreeZero := natDegree_eq_zero_of_isUnit unit
  rw [modulus_natDegree] at degreeZero
  omega

set_option maxRecDepth 10000 in
theorem modulus_dvd_full_frobenius :
    modulus ∣ (X : Polynomial (ZMod 2)) ^ (2 ^ 128) - X := by
  obtain ⟨quotient, identity⟩ := full_frobenius_congruence
  change (X : Polynomial (ZMod 2)) ^ (2 ^ 128) =
    X + quotient * modulus at identity
  refine ⟨quotient, ?_⟩
  apply (sub_eq_iff_eq_add).2
  calc
    (X : Polynomial (ZMod 2)) ^ (2 ^ 128) =
        X + quotient * modulus := identity
    _ = modulus * quotient + X := by ring

theorem first_product_exhausted : (halfRemainder ^^^ 2) >>> 128 = 0 := by
  decide +kernel

theorem second_product_exhausted : reduction >>> 129 = 0 := by
  decide +kernel

theorem first_product_no_overflow (offset : Nat) (bound : offset < 128) :
    (bezoutU <<< offset).getLsbD 255 = false := by
  have checked : ∀ index : Fin 128,
      (bezoutU <<< index.val).getLsbD 255 = false := by decide +kernel
  exact checked ⟨offset, bound⟩

theorem second_product_no_overflow (offset : Nat) (bound : offset < 129) :
    (bezoutV <<< offset).getLsbD 255 = false := by
  have checked : ∀ index : Fin 129,
      (bezoutV <<< index.val).getLsbD 255 = false := by decide +kernel
  exact checked ⟨offset, bound⟩

theorem short_fuel_bezout_vector :
    GF128Bit.carrylessFuel 128 0 bezoutU (halfRemainder ^^^ 2) ^^^
      GF128Bit.carrylessFuel 129 0 bezoutV reduction = 1 := by
  decide +kernel

theorem bezout_polynomial :
    denote bezoutU * denote (halfRemainder ^^^ 2) +
      denote bezoutV * denote reduction = 1 := by
  have first :
      denote (GF128Bit.carrylessFuel 128 0 bezoutU (halfRemainder ^^^ 2)) =
        denote bezoutU * denote (halfRemainder ^^^ 2) := by
    simpa only [denote_zero, zero_add] using
      carrylessFuel_denote 128 0 bezoutU (halfRemainder ^^^ 2)
        first_product_exhausted first_product_no_overflow
  have second :
      denote (GF128Bit.carrylessFuel 129 0 bezoutV reduction) =
        denote bezoutV * denote reduction := by
    simpa only [denote_zero, zero_add] using
      carrylessFuel_denote 129 0 bezoutV reduction
        second_product_exhausted second_product_no_overflow
  have exactBits := congrArg denote short_fuel_bezout_vector
  rw [denote_xor, first, second, denote_one] at exactBits
  exact exactBits

theorem half_frobenius_coprime :
    IsCoprime (denote (halfRemainder ^^^ 2)) (denote reduction) :=
  ⟨denote bezoutU, denote bezoutV, bezout_polynomial⟩

theorem denote_two : denote (2 : GF128Bit.Wide) = X := by
  simpa using denote_single_bit 1 (by decide)

theorem half_frobenius_coprime_reduction :
    IsCoprime (denote halfRemainder + X)
      (X ^ 128 + X ^ 7 + X ^ 2 + X + 1) := by
  simpa only [denote_xor, denote_two, reduction_polynomial] using
    half_frobenius_coprime

end Cryptopals.GF128Polynomial
