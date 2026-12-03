import RSA61DirectResidueLog
import RSA61FindWork

set_option autoImplicit false
set_option Elab.async false

/-! Bit-priced manual residue scan. The projected base and target are
computed once and cached before the finite first-match loop. -/
namespace Cryptopals.RSA61DirectResidueBitWork

open ModularArithmetic
open EuclideanWorkBound
open RSA61PowerBitWork
open RSA61FindWork
open RSA61DirectResidueLog

variable (n : Nat) [NeZero n]

def directResidueBits (base target : (ZMod n)ˣ)
    (period factor : Nat) : Option Nat × Nat :=
  if 0 < factor then
    let projection := period / factor
    let projectedBase := bitCountedPower (base : ZMod n).val projection n
    let projectedTarget := bitCountedPower (target : ZMod n).val projection n
    let found := findCounted
      (fun index =>
        let trial := bitCountedPower projectedBase.1 index n
        (decide (trial.1 = projectedTarget.1), trial.2 + 129))
      (List.range factor)
    (found.1, projectedBase.2 + projectedTarget.2 + found.2 +
      divisionCharge period factor + 10000)
  else (none, 0)

omit [NeZero n] in
theorem direct_residue_bits_value (base target : (ZMod n)ˣ)
    (period factor : Nat) :
    (directResidueBits n base target period factor).1 =
      directResidue n base target period factor := by
  by_cases positive : 0 < factor
  · simp only [directResidueBits, directResidue, ite_eq_left positive,
      find_counted_value]
    congr 1
    funext index
    simp only [bit_counted_value]
  · simp only [directResidueBits, directResidue, ite_eq_right positive]

theorem quotient_price_128_16 (period factor : Nat)
    (periodBound : period < 2 ^ 128) (factorBound : factor < 60001) :
    divisionCharge period factor ≤ 21025 := by
  have pSize : period.size ≤ 128 := Nat.size_le.mpr periodBound
  have fWidth : factor < 2 ^ 16 := by omega
  have fSize : factor.size ≤ 16 := Nat.size_le.mpr fWidth
  unfold divisionCharge
  nlinarith

theorem direct_residue_bits_work_le (base target : (ZMod n)ˣ)
    (period factor : Nat) (positive : 0 < n)
    (modulusBound : n < 2 ^ 128)
    (periodBound : period < 2 ^ 128)
    (factorBound : factor < 60001) :
    (directResidueBits n base target period factor).2 ≤
      7686264000000 := by
  by_cases factorPositive : 0 < factor
  · let projection := period / factor
    let projectedBase := bitCountedPower (base : ZMod n).val projection n
    let projectedTarget := bitCountedPower (target : ZMod n).val projection n
    have baseBound : (base : ZMod n).val < 2 ^ 256 :=
      (ZMod.val_lt _).trans (modulusBound.trans (by norm_num))
    have targetBound : (target : ZMod n).val < 2 ^ 256 :=
      (ZMod.val_lt _).trans (modulusBound.trans (by norm_num))
    have projectionBound : projection < 2 ^ 128 :=
      (Nat.div_le_self _ _).trans_lt periodBound
    have baseWork := bit_counted_cost_le_128 (base : ZMod n).val
      projection n positive baseBound projectionBound modulusBound
    have targetWork := bit_counted_cost_le_128 (target : ZMod n).val
      projection n positive targetBound projectionBound modulusBound
    have projectedBound : projectedBase.1 < 2 ^ 256 := by
      have reduced : projectedBase.1 < n := by
        dsimp only [projectedBase]
        rw [bit_counted_value]
        exact powMod_bound _ _ n positive
      exact reduced.trans (modulusBound.trans (by norm_num))
    have trialBound : ∀ index ∈ List.range factor,
        ((fun index =>
          let trial := bitCountedPower projectedBase.1 index n
          (decide (trial.1 = projectedTarget.1), trial.2 + 129)) index).2 ≤
          128100129 := by
      intro index inside
      have within : index < 2 ^ 128 :=
        (List.mem_range.mp inside).trans (factorBound.trans (by norm_num))
      have trial := bit_counted_cost_le_128 projectedBase.1 index n
        positive projectedBound within modulusBound
      dsimp only
      omega
    have scan := find_counted_work_le
      (fun index =>
        let trial := bitCountedPower projectedBase.1 index n
        (decide (trial.1 = projectedTarget.1), trial.2 + 129))
      (List.range factor) 128100129 trialBound
    simp only [List.length_range] at scan
    have quotient := quotient_price_128_16 period factor periodBound factorBound
    have factorCap : factor ≤ 60000 := by omega
    have baseWork' : projectedBase.2 ≤ 128100000 := baseWork
    have targetWork' : projectedTarget.2 ≤ 128100000 := targetWork
    simp only [directResidueBits, ite_eq_left factorPositive]
    change projectedBase.2 + projectedTarget.2 +
      (findCounted
        (fun index =>
          let trial := bitCountedPower projectedBase.1 index n
          (decide (trial.1 = projectedTarget.1), trial.2 + 129))
        (List.range factor)).2 + divisionCharge period factor + 10000 ≤
        7686264000000
    have scan' :
        (findCounted
          (fun index =>
            let trial := bitCountedPower projectedBase.1 index n
            (decide (trial.1 = projectedTarget.1), trial.2 + 129))
          (List.range factor)).2 ≤ factor * 128100129 := scan
    omega
  · simp only [directResidueBits, ite_eq_right factorPositive]
    omega

end Cryptopals.RSA61DirectResidueBitWork
