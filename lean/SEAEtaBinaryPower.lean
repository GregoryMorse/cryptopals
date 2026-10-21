import SEAEtaPowerStreams
import Mathlib.Tactic

/-! Exponentiation by squaring with a low-first array truncated after each
multiply. This is the power loop used by both SEA eta generators; the source
skips the last unused squaring, which does not affect the returned array. -/

namespace Cryptopals.SEAEtaBinaryPower

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaPowerStreams

variable {R : Type*} [CommSemiring R]

def finiteMultiply (left right : Nat → R) (precision : Nat) : Nat → R :=
  finitePrefix (fun n => convolutionCoefficient left right n) precision

def agrees (precision : Nat) (array : Nat → R) (series : PowerSeries R) : Prop :=
  ∀ n < precision, array n = PowerSeries.coeff n series

theorem prefix_agrees (precision : Nat) (array : Nat → R)
    (series : PowerSeries R) (same : agrees precision array series) :
    agrees precision (finitePrefix array precision) series := by
  intro n inside
  simpa [finitePrefix, inside] using same n inside

theorem multiply_agrees (precision : Nat) (left right : Nat → R)
    (leftSeries rightSeries : PowerSeries R)
    (leftSame : agrees precision left leftSeries)
    (rightSame : agrees precision right rightSeries) :
    agrees precision (finiteMultiply left right precision)
      (leftSeries * rightSeries) := by
  intro n inside
  simp only [finiteMultiply, finitePrefix, inside, ite_true]
  have leftIdentity :
      convolutionCoefficient left right n =
        convolutionCoefficient
          (fun k => PowerSeries.coeff k leftSeries)
          (fun k => PowerSeries.coeff k rightSeries) n := by
    unfold convolutionCoefficient
    apply Finset.sum_congr rfl
    intro k member
    have bound : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp member)
    rw [leftSame k (by omega), rightSame (n-k) (by omega)]
  rw [leftIdentity]
  have formalLeft :
      formalPower (fun k => PowerSeries.coeff k leftSeries) = leftSeries := by
    ext k
    simp [formalPower]
  have formalRight :
      formalPower (fun k => PowerSeries.coeff k rightSeries) = rightSeries := by
    ext k
    simp [formalPower]
  rw [← power_product_coefficient, formalLeft, formalRight]

/-- The source's accumulator and base are finite coefficient arrays. -/
noncomputable def binaryArray (result base : Nat → R)
    (precision : Nat) : (exponent : Nat) → Nat → R
  | 0 => finitePrefix result precision
  | exponent+1 =>
      let updated := if (exponent+1) % 2 = 1 then
        finiteMultiply result base precision else finitePrefix result precision
      binaryArray updated (finiteMultiply base base precision)
        precision ((exponent+1)/2)
termination_by exponent => exponent
decreasing_by omega

noncomputable def binaryFormal (result base : PowerSeries R) :
    (exponent : Nat) → PowerSeries R
  | 0 => result
  | exponent+1 =>
      let updated := if (exponent+1) % 2 = 1 then result * base else result
      binaryFormal updated (base * base) ((exponent+1)/2)
termination_by exponent => exponent
decreasing_by omega

theorem binary_array_agrees (precision exponent : Nat) :
    ∀ (result base : Nat → R) (resultSeries baseSeries : PowerSeries R),
      agrees precision result resultSeries →
      agrees precision base baseSeries →
      agrees precision (binaryArray result base precision exponent)
        (binaryFormal resultSeries baseSeries exponent) := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
    cases exponent with
    | zero =>
        intro result base resultSeries baseSeries resultSame _
        simpa only [binaryArray, binaryFormal] using
          prefix_agrees precision result resultSeries resultSame
    | succ previous =>
        intro result base resultSeries baseSeries resultSame baseSame
        let updated := if (previous+1) % 2 = 1 then
          finiteMultiply result base precision else finitePrefix result precision
        let updatedSeries := if (previous+1) % 2 = 1 then
          resultSeries * baseSeries else resultSeries
        have updatedSame : agrees precision updated updatedSeries := by
          dsimp [updated, updatedSeries]
          split_ifs
          · exact multiply_agrees precision result base resultSeries baseSeries
              resultSame baseSame
          · exact prefix_agrees precision result resultSeries resultSame
        have squaredSame := multiply_agrees precision base base
          baseSeries baseSeries baseSame baseSame
        have smaller : (previous+1)/2 < previous+1 := by omega
        simpa only [binaryArray, binaryFormal, updated, updatedSeries] using
          ih ((previous+1)/2) smaller updated
            (finiteMultiply base base precision)
            updatedSeries (baseSeries * baseSeries)
            updatedSame squaredSame

theorem binary_formal_correct (exponent : Nat) :
    ∀ (result base : PowerSeries R),
      binaryFormal result base exponent = result * base^exponent := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
    cases exponent with
    | zero =>
        intro result base
        simp [binaryFormal]
    | succ previous =>
        intro result base
        have smaller : (previous+1)/2 < previous+1 := by omega
        rw [binaryFormal, ih ((previous+1)/2) smaller]
        have square : (base * base)^((previous+1)/2) =
            base^(2*((previous+1)/2)) := by
          rw [← pow_two, ← pow_mul]
        rw [square]
        by_cases odd : (previous+1)%2 = 1
        · have decomposition : previous+1 = 2*((previous+1)/2)+1 := by omega
          simp only [odd, ite_true]
          conv_rhs => rw [decomposition, pow_add]
          simp only [pow_one]
          ring
        · have remainder : (previous+1)%2 = 0 := by omega
          have decomposition : previous+1 = 2*((previous+1)/2) := by omega
          simp only [odd, ite_false]
          conv_rhs => rw [decomposition]

/-- Every retained cell of the binary-power accumulator equals the actual
formal power coefficient, for any coefficient semiring. -/
theorem binary_power_retained (base : Nat → R) (precision exponent n : Nat)
    (inside : n < precision) :
    binaryArray (finitePrefix (oneStream : Nat → R) precision)
        (finitePrefix base precision) precision exponent n =
      PowerSeries.coeff n ((formalPower base)^exponent) := by
  have oneFormal : formalPower (oneStream : Nat → R) = 1 := by
    simpa only [powerStream, pow_zero] using
      (power_stream_formal base 0)
  have resultSame : agrees precision
      (finitePrefix (oneStream : Nat → R) precision) 1 := by
    intro k retained
    simp only [finitePrefix, ite_eq_left retained]
    rw [← oneFormal]
    simp [formalPower]
  have baseSame : agrees precision (finitePrefix base precision)
      (formalPower base) := by
    intro k retained
    simp [finitePrefix, retained, formalPower]
  have simulation := binary_array_agrees precision exponent
    (finitePrefix (oneStream : Nat → R) precision)
    (finitePrefix base precision) 1 (formalPower base)
    resultSame baseSame n inside
  rw [binary_formal_correct, one_mul] at simulation
  exact simulation

theorem binary_power_eq_repeated (base : Nat → R)
    (precision exponent n : Nat) (inside : n < precision) :
    binaryArray (finitePrefix (oneStream : Nat → R) precision)
        (finitePrefix base precision) precision exponent n =
      finitePowerStream base precision exponent n := by
  rw [binary_power_retained base precision exponent n inside,
    finite_power_stream_exact]
  simp only [finitePrefix, ite_eq_left inside]
  rw [power_stream_coefficient]

theorem prefix_idempotent (array : Nat → R) (precision : Nat) :
    finitePrefix (finitePrefix array precision) precision =
      finitePrefix array precision := by
  funext n
  by_cases inside : n < precision <;> simp [finitePrefix, inside]

theorem finite_multiply_is_prefix (left right : Nat → R) (precision : Nat) :
    finitePrefix (finiteMultiply left right precision) precision =
      finiteMultiply left right precision := by
  exact prefix_idempotent _ precision

/-- The exact branch structure of Python/C# `SeriesRing.power`: after
shifting the exponent, the source skips the now-unused final squaring. -/
noncomputable def sourceBinaryArray (result base : Nat → R)
    (precision : Nat) : (exponent : Nat) → Nat → R
  | 0 => finitePrefix result precision
  | exponent+1 =>
      let updated := if (exponent+1) % 2 = 1 then
        finiteMultiply result base precision else finitePrefix result precision
      let half := (exponent+1)/2
      if half = 0 then updated else
        sourceBinaryArray updated (finiteMultiply base base precision)
          precision half
termination_by exponent => exponent
decreasing_by omega

theorem source_binary_eq_binary (precision exponent : Nat) :
    ∀ (result base : Nat → R),
      sourceBinaryArray result base precision exponent =
        binaryArray result base precision exponent := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
    cases exponent with
    | zero =>
        intro result base
        simp only [sourceBinaryArray, binaryArray]
    | succ previous =>
        intro result base
        simp only [sourceBinaryArray, binaryArray]
        let updated := if (previous+1) % 2 = 1 then
          finiteMultiply result base precision else finitePrefix result precision
        let squared := finiteMultiply base base precision
        have updatedPrefix : finitePrefix updated precision = updated := by
          dsimp [updated]
          split_ifs
          · exact finite_multiply_is_prefix result base precision
          · exact prefix_idempotent result precision
        change (if (previous+1)/2 = 0 then updated else
          sourceBinaryArray updated squared precision ((previous+1)/2)) =
            binaryArray updated squared precision ((previous+1)/2)
        by_cases halt : (previous+1)/2 = 0
        · simp only [halt, ite_true, binaryArray]
          exact updatedPrefix.symm
        · simp only [halt, ite_false]
          exact ih ((previous+1)/2) (by omega) updated squared

theorem source_binary_power_eq_repeated (base : Nat → R)
    (precision exponent n : Nat) (inside : n < precision) :
    sourceBinaryArray (finitePrefix (oneStream : Nat → R) precision)
        (finitePrefix base precision) precision exponent n =
      finitePowerStream base precision exponent n := by
  rw [source_binary_eq_binary precision exponent]
  exact binary_power_eq_repeated base precision exponent n inside

theorem source_binary_prefix_eq_repeated (base : Nat → R)
    (precision exponent : Nat) :
    finitePrefix
      (sourceBinaryArray (finitePrefix (oneStream : Nat → R) precision)
        (finitePrefix base precision) precision exponent) precision =
      finitePowerStream base precision exponent := by
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix, ite_eq_left inside]
    exact source_binary_power_eq_repeated base precision exponent n inside
  · rw [finite_power_stream_exact]
    simp [finitePrefix, inside]

end Cryptopals.SEAEtaBinaryPower
