import SchoofTorsionRing
import Mathlib.Data.ZMod.Basic
import Mathlib.Algebra.Field.ZMod
import Mathlib.Algebra.Polynomial.Degree.IsMonicOfDegree

/-! Refinement from the hosts' integer `% p` coefficient updates to the
    `ZMod p` arithmetic used by the Schoof torsion-ring proof. -/
namespace Cryptopals.SchoofIntBridge

open Cryptopals.SchoofTorsionRing
open Polynomial

def castCoefficients (p : Nat) : List Int → List (ZMod p)
  | [] => []
  | value :: rest => (value : ZMod p) :: castCoefficients p rest

theorem castCoefficients_eq_map (p : Nat) (values : List Int) :
    castCoefficients p values = values.map (fun value => (value : ZMod p)) := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp [castCoefficients, ih]

theorem castCoefficients_length (p : Nat) (values : List Int) :
    (castCoefficients p values).length = values.length := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp [castCoefficients, ih]

theorem castCoefficients_getLast (p : Nat) (values : List Int)
    (nonempty : values ≠ []) :
    (castCoefficients p values).getLast
      (by
        intro empty
        have lengthZero := congrArg List.length empty
        rw [castCoefficients_length] at lengthZero
        exact nonempty (List.length_eq_zero_iff.mp lengthZero)) =
      ((values.getLast nonempty : Int) : ZMod p) := by
  induction values with
  | nil => contradiction
  | cons value rest ih =>
    cases rest with
    | nil => rfl
    | cons next tail =>
      have tailNonempty : next :: tail ≠ [] := by simp
      simpa [castCoefficients] using ih tailNonempty

theorem castCoefficients_append (p : Nat) (left right : List Int) :
    castCoefficients p (left ++ right) =
      castCoefficients p left ++ castCoefficients p right := by
  induction left with
  | nil => rfl
  | cons value rest ih => simp [castCoefficients, ih]

theorem castCoefficients_get (p : Nat) (values : List Int) (index : Nat)
    (inRange : index < values.length) :
    (castCoefficients p values).get
      ⟨index, by simpa [castCoefficients_length] using inRange⟩ =
      (values.get ⟨index, inRange⟩ : ZMod p) := by
  induction values generalizing index with
  | nil => simp at inRange
  | cons head tail ih =>
      cases index with
      | zero => rfl
      | succ index =>
          have inner : index < tail.length := by simpa using inRange
          simpa [castCoefficients] using ih index inner

theorem castCoefficients_take (p : Nat) (values : List Int) (count : Nat) :
    castCoefficients p (values.take count) =
      (castCoefficients p values).take count := by
  induction values generalizing count with
  | nil => simp [castCoefficients]
  | cons head tail ih =>
      cases count with
      | zero => rfl
      | succ count => simpa [castCoefficients] using ih count

theorem castCoefficients_set (p : Nat) (values : List Int)
    (index : Nat) (replacement : Int) (inRange : index < values.length) :
    castCoefficients p (values.set index replacement) =
      (castCoefficients p values).set index (replacement : ZMod p) := by
  induction values generalizing index with
  | nil => simp at inRange
  | cons head tail ih =>
      cases index with
      | zero => rfl
      | succ index =>
          have inner : index < tail.length := by simpa using inRange
          simpa [castCoefficients] using ih index inner

theorem fromCoefficients_cast_set_zero (p : Nat) (values : List Int)
    (index : Nat) (replacement : Int) (inRange : index < values.length)
    (emptyCell : values.get ⟨index, inRange⟩ = 0) :
    fromCoefficients (castCoefficients p (values.set index replacement)) =
      fromCoefficients (castCoefficients p values) +
        C (replacement : ZMod p) * X ^ index := by
  have castRange : index < (castCoefficients p values).length := by
    simpa [castCoefficients_length] using inRange
  have castEmpty : (castCoefficients p values).get ⟨index, castRange⟩ = 0 := by
    rw [castCoefficients_get p values index inRange, emptyCell]
    simp
  rw [castCoefficients_set p values index replacement inRange]
  rw [fromCoefficients_set (castCoefficients p values) index
    (replacement : ZMod p) castRange]
  rw [castEmpty]
  simp

theorem cast_mod (p : Nat) (value : Int) :
    ((value % (p : Int) : Int) : ZMod p) = (value : ZMod p) := by
  exact ZMod.intCast_mod value p

/-- The nonnegative Euclidean loop shared by Python's manual inverse and
C#'s `BigInteger` inverse. Signed Bézout coefficients remain integers. -/
def extendedInverseLoop (oldR r : Nat) (oldS s : Int) : Nat × Int :=
  if _zero : r = 0 then (oldR, oldS)
  else
    let quotient := oldR / r
    extendedInverseLoop r (oldR % r) s (oldS - (quotient : Int) * s)
termination_by r
decreasing_by
  exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

theorem extendedInverseLoop_mod_invariant (p : Nat) (value : ZMod p)
    (oldR r : Nat) (oldS s : Int)
    (oldLaw : (oldS : ZMod p) * value = (oldR : ZMod p))
    (newLaw : (s : ZMod p) * value = (r : ZMod p)) :
    let result := extendedInverseLoop oldR r oldS s
    (result.2 : ZMod p) * value = (result.1 : ZMod p) := by
  fun_induction extendedInverseLoop oldR r oldS s with
  | case1 => exact oldLaw
  | case2 oldR r oldS s _zero quotient ih =>
      apply ih newLaw
      have division := Nat.mod_add_div oldR r
      have castDivision := congrArg (fun n : Nat => (n : ZMod p)) division
      simp only [Nat.cast_add, Nat.cast_mul] at castDivision
      push_cast
      rw [sub_mul, oldLaw, _root_.mul_assoc, newLaw]
      linear_combination -castDivision

theorem extendedInverseLoop_gcd (oldR r : Nat) (oldS s : Int) :
    (extendedInverseLoop oldR r oldS s).1 = Nat.gcd oldR r := by
  fun_induction extendedInverseLoop oldR r oldS s with
  | case1 oldR oldS s => simp
  | case2 oldR r oldS s h quotient ih =>
      rw [Nat.gcd_comm oldR r, Nat.gcd_rec,
        Nat.gcd_comm (oldR % r) r]
      exact ih

def manualInverseNat (p value : Nat) : Option Int :=
  let result := extendedInverseLoop (value % p) p 1 0
  if result.1 = 1 then some (result.2 % (p : Int)) else none

theorem manualInverseNat_correct (p value : Nat)
    [Fact (Nat.Prime p)] (nonzero : (value : ZMod p) ≠ 0) :
    ∃ inverse, manualInverseNat p value = some inverse ∧
      (value : ZMod p) * (inverse : ZMod p) = 1 := by
  have prime : Nat.Prime p := Fact.out
  have residueNonzero : value % p ≠ 0 := by
    intro zero
    apply nonzero
    have castZero : ((value % p : Nat) : ZMod p) = 0 := by simp [zero]
    simpa using castZero
  have notDivides : ¬p ∣ value % p := by
    intro divides
    apply residueNonzero
    have zero := Nat.mod_eq_zero_of_dvd divides
    simpa [Nat.mod_eq_of_lt (Nat.mod_lt value prime.pos)] using zero
  have coprime : Nat.Coprime (value % p) p :=
    (prime.coprime_iff_not_dvd.mpr notDivides).symm
  let result := extendedInverseLoop (value % p) p 1 0
  have gcdOne : result.1 = 1 := by
    rw [extendedInverseLoop_gcd]
    exact coprime
  have invariant := extendedInverseLoop_mod_invariant p (value : ZMod p)
    (value % p) p 1 0 (by simp) (by simp)
  have inverseLaw : (result.2 : ZMod p) * (value : ZMod p) = 1 := by
    simpa [result, gcdOne] using invariant
  refine ⟨result.2 % (p : Int), ?_, ?_⟩
  · simp [manualInverseNat, result, gcdOne]
  · rw [cast_mod]
    rw [_root_.mul_comm]
    exact inverseLaw

def manualInverseInt (p : Nat) (value : Int) : Option Int :=
  manualInverseNat p (value % (p : Int)).toNat

theorem manualInverseInt_correct (p : Nat) [Fact (Nat.Prime p)]
    (value : Int) (nonzero : (value : ZMod p) ≠ 0) :
    ∃ inverse, manualInverseInt p value = some inverse ∧
      (value : ZMod p) * (inverse : ZMod p) = 1 := by
  have positive : 0 < (p : Int) := by
    exact_mod_cast (Fact.out : Nat.Prime p).pos
  have residueNonnegative : 0 ≤ value % (p : Int) :=
    Int.emod_nonneg _ (by omega)
  have residueCast : (((value % (p : Int)).toNat : Nat) : ZMod p) =
      (value : ZMod p) := by
    have integerValue : ((value % (p : Int)).toNat : Int) =
        value % (p : Int) := Int.toNat_of_nonneg residueNonnegative
    calc
      (((value % (p : Int)).toNat : Nat) : ZMod p) =
          (((value % (p : Int)).toNat : Int) : ZMod p) := by norm_cast
      _ = ((value % (p : Int) : Int) : ZMod p) := by rw [integerValue]
      _ = (value : ZMod p) := cast_mod p value
  obtain ⟨inverse, found, law⟩ := manualInverseNat_correct p
    (value % (p : Int)).toNat (by simpa [residueCast] using nonzero)
  exact ⟨inverse, found, by simpa [residueCast] using law⟩

theorem manualInverseInt_zero (p : Nat) [Fact (Nat.Prime p)]
    (value : Int) (zero : (value : ZMod p) = 0) :
    manualInverseInt p value = none := by
  have residueZero : value % (p : Int) = 0 :=
    Int.emod_eq_zero_of_dvd
      ((ZMod.intCast_zmod_eq_zero_iff_dvd value p).1 zero)
  have prime : Nat.Prime p := Fact.out
  have positive : p ≠ 0 := prime.ne_zero
  have notOne : p ≠ 1 := prime.ne_one
  simp [manualInverseInt, residueZero, manualInverseNat,
    extendedInverseLoop, positive, notOne]

theorem cast_subtract_mod (p : Nat) (value lead coefficient : Int) :
    (((value - lead * coefficient) % (p : Int) : Int) : ZMod p) =
      (value : ZMod p) - (lead : ZMod p) * (coefficient : ZMod p) := by
  simp

def addIntegerCoefficient (values : List Int) (index : Nat)
    (delta : Int) (inRange : index < values.length) : List Int :=
  values.set index (values.get ⟨index, inRange⟩ + delta)

theorem addIntegerCoefficient_zero (values : List Int) (index : Nat)
    (inRange : index < values.length) :
    addIntegerCoefficient values index 0 inRange = values := by
  simp [addIntegerCoefficient]

theorem cast_addIntegerCoefficient (p : Nat) (values : List Int)
    (index : Nat) (delta : Int) (inRange : index < values.length) :
    castCoefficients p (addIntegerCoefficient values index delta inRange) =
      addCoefficient (castCoefficients p values) index (delta : ZMod p)
        (by simpa [castCoefficients_length] using inRange) := by
  rw [addIntegerCoefficient, castCoefficients_set]
  unfold addCoefficient
  rw [castCoefficients_get]
  simp
  all_goals assumption

theorem fromCoefficients_cast_addIntegerCoefficient (p : Nat)
    (values : List Int) (index : Nat) (delta : Int)
    (inRange : index < values.length) :
    fromCoefficients
        (castCoefficients p (addIntegerCoefficient values index delta inRange)) =
      fromCoefficients (castCoefficients p values) +
        C (delta : ZMod p) * X ^ index := by
  rw [cast_addIntegerCoefficient,
    fromCoefficients_addCoefficient]

def accumulateIntegerRow (values coefficients : List Int)
    (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) : List Int :=
  match coefficients with
  | [] => values
  | coefficient :: rest =>
      let inRange : start < values.length := by simp at fits; omega
      let updated := addIntegerCoefficient values start
        (lead * coefficient) inRange
      let remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, addIntegerCoefficient] at fits ⊢
        omega
      accumulateIntegerRow updated rest (start + 1) lead remaining

theorem accumulateIntegerRow_length (values coefficients : List Int)
    (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    (accumulateIntegerRow values coefficients start lead fits).length =
      values.length := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := addIntegerCoefficient values start (lead * coefficient)
        inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, addIntegerCoefficient] at fits ⊢
        omega
      rw [accumulateIntegerRow]
      change (accumulateIntegerRow updated rest (start + 1) lead remaining).length = _
      rw [ih updated (start + 1) remaining]
      simp [updated, addIntegerCoefficient]

theorem accumulateIntegerRow_zero_lead (values coefficients : List Int)
    (start : Nat) (fits : start + coefficients.length ≤ values.length) :
    accumulateIntegerRow values coefficients start 0 fits = values := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := addIntegerCoefficient values start (0 * coefficient)
        inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, addIntegerCoefficient] at fits ⊢
        omega
      rw [accumulateIntegerRow]
      change accumulateIntegerRow updated rest (start + 1) 0 remaining = _
      rw [ih updated (start + 1) remaining]
      simp [updated, addIntegerCoefficient_zero]

theorem fromCoefficients_cast_accumulateIntegerRow (p : Nat)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    fromCoefficients
        (castCoefficients p (accumulateIntegerRow values coefficients
          start lead fits)) =
      fromCoefficients (castCoefficients p values) +
        C (lead : ZMod p) * X ^ start *
          fromCoefficients (castCoefficients p coefficients) := by
  induction coefficients generalizing values start with
  | nil => simp [accumulateIntegerRow, castCoefficients,
      fromCoefficients_empty]
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := addIntegerCoefficient values start (lead * coefficient)
        inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, addIntegerCoefficient] at fits ⊢
        omega
      rw [accumulateIntegerRow]
      change fromCoefficients (castCoefficients p
        (accumulateIntegerRow updated rest (start + 1) lead remaining)) = _
      rw [ih updated (start + 1) remaining,
        fromCoefficients_cast_addIntegerCoefficient p values start
          (lead * coefficient) inRange,
        castCoefficients, fromCoefficients_cons, pow_succ]
      simp only [Int.cast_mul, map_mul]
      ring

def accumulateIntegerRows (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    List Int :=
  match left with
  | [] => values
  | coefficient :: rest =>
      let rowFits : start + right.length ≤ values.length := by
        simp at fits
        omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      let remaining : start + 1 + rest.length + right.length ≤
          updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp at fits
        omega
      accumulateIntegerRows updated rest right (start + 1) remaining

theorem accumulateIntegerRows_length (values left right : List Int)
    (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    (accumulateIntegerRows values left right start fits).length =
      values.length := by
  induction left generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have rowFits : start + right.length ≤ values.length := by
        simp at fits
        omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      have remaining : start + 1 + rest.length + right.length ≤
          updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp at fits
        omega
      rw [accumulateIntegerRows]
      change (accumulateIntegerRows updated rest right (start + 1)
        remaining).length = _
      rw [ih updated (start + 1) remaining,
        accumulateIntegerRow_length]

theorem fromCoefficients_cast_accumulateIntegerRows (p : Nat)
    (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    fromCoefficients
        (castCoefficients p (accumulateIntegerRows values left right start fits)) =
      fromCoefficients (castCoefficients p values) +
        X ^ start * fromCoefficients (castCoefficients p left) *
          fromCoefficients (castCoefficients p right) := by
  induction left generalizing values start with
  | nil => simp [accumulateIntegerRows, castCoefficients,
      fromCoefficients_empty]
  | cons coefficient rest ih =>
      have rowFits : start + right.length ≤ values.length := by
        simp at fits
        omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      have remaining : start + 1 + rest.length + right.length ≤
          updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp at fits
        omega
      rw [accumulateIntegerRows]
      change fromCoefficients (castCoefficients p
        (accumulateIntegerRows updated rest right (start + 1) remaining)) = _
      rw [ih updated (start + 1) remaining,
        fromCoefficients_cast_accumulateIntegerRow p values right start
          coefficient rowFits,
        castCoefficients, fromCoefficients_cons, pow_succ]
      ring

def accumulateIntegerRowsSkip (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    List Int :=
  match left with
  | [] => values
  | coefficient :: rest =>
      if zero : coefficient = 0 then
        let remaining : start + 1 + rest.length + right.length ≤
            values.length + 1 := by
          simp at fits
          omega
        accumulateIntegerRowsSkip values rest right (start + 1) remaining
      else
        let rowFits : start + right.length ≤ values.length := by
          simp at fits
          omega
        let updated := accumulateIntegerRow values right start coefficient rowFits
        let remaining : start + 1 + rest.length + right.length ≤
            updated.length + 1 := by
          rw [accumulateIntegerRow_length]
          simp at fits
          omega
        accumulateIntegerRowsSkip updated rest right (start + 1) remaining

theorem accumulateIntegerRowsSkip_eq (values left right : List Int)
    (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    accumulateIntegerRowsSkip values left right start fits =
      accumulateIntegerRows values left right start fits := by
  induction left generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      rw [accumulateIntegerRowsSkip, accumulateIntegerRows]
      by_cases zero : coefficient = 0
      · simp only [dite_eq_left zero]
        have rowFits : start + right.length ≤ values.length := by
          simp at fits
          omega
        have unchanged : accumulateIntegerRow values right start coefficient
            rowFits = values := by
          subst coefficient
          exact accumulateIntegerRow_zero_lead values right start rowFits
        simp only [unchanged]
        exact ih values (start + 1) (by simp at fits; omega)
      · simp only [dite_eq_right zero]
        let rowFits : start + right.length ≤ values.length := by
          simp at fits
          omega
        let updated := accumulateIntegerRow values right start coefficient rowFits
        have remaining : start + 1 + rest.length + right.length ≤
            updated.length + 1 := by
          rw [accumulateIntegerRow_length]
          simp at fits
          omega
        exact ih updated (start + 1) remaining

def subtractIntegerCoefficient (p : Nat) (values : List Int) (index : Nat)
    (delta : Int) (inRange : index < values.length) : List Int :=
  values.set index ((values.get ⟨index, inRange⟩ - delta) % (p : Int))

theorem cast_subtractIntegerCoefficient (p : Nat) (values : List Int)
    (index : Nat) (delta : Int) (inRange : index < values.length) :
    castCoefficients p (subtractIntegerCoefficient p values index delta inRange) =
      subtractCoefficient (castCoefficients p values) index (delta : ZMod p)
        (by simpa [castCoefficients_length] using inRange) := by
  induction values generalizing index with
  | nil => simp at inRange
  | cons head tail ih =>
      cases index with
      | zero =>
          simp [castCoefficients, subtractIntegerCoefficient,
            subtractCoefficient]
      | succ index =>
          have inner : index < tail.length := by simpa using inRange
          simpa [castCoefficients, subtractIntegerCoefficient,
            subtractCoefficient] using ih index inner

theorem cast_subtractIntegerProduct (p : Nat) (values : List Int)
    (index : Nat) (lead coefficient : Int) (inRange : index < values.length) :
    castCoefficients p
        (subtractIntegerCoefficient p values index (lead * coefficient) inRange) =
      subtractCoefficient (castCoefficients p values) index
        ((lead : ZMod p) * (coefficient : ZMod p))
        (by simpa [castCoefficients_length] using inRange) := by
  simpa only [Int.cast_mul] using
    cast_subtractIntegerCoefficient p values index (lead * coefficient) inRange

def subtractIntegerRow (p : Nat) (values coefficients : List Int)
    (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) : List Int :=
  match coefficients with
  | [] => values
  | coefficient :: rest =>
      let inRange : start < values.length := by simp at fits; omega
      let updated := subtractIntegerCoefficient p values start
        (lead * coefficient) inRange
      let remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractIntegerCoefficient] at fits ⊢
        omega
      subtractIntegerRow p updated rest (start + 1) lead remaining

theorem subtractIntegerRow_length (p : Nat) (values coefficients : List Int)
    (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    (subtractIntegerRow p values coefficients start lead fits).length =
      values.length := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := subtractIntegerCoefficient p values start
        (lead * coefficient) inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractIntegerCoefficient] at fits ⊢
        omega
      rw [subtractIntegerRow.eq_def]
      change (subtractIntegerRow p updated rest (start + 1) lead remaining).length = _
      rw [ih updated (start + 1) remaining]
      simp [updated, subtractIntegerCoefficient]

theorem subtractIntegerRow_get_outside (p : Nat)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length)
    (target : Nat) (within : target < values.length)
    (outside : target < start ∨ start + coefficients.length ≤ target) :
    (subtractIntegerRow p values coefficients start lead fits).get
      ⟨target, by rw [subtractIntegerRow_length]; exact within⟩ =
      values.get ⟨target, within⟩ := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      let inRange : start < values.length := by simp at fits; omega
      let updated := subtractIntegerCoefficient p values start
        (lead * coefficient) inRange
      let remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractIntegerCoefficient] at fits ⊢
        omega
      have updatedRange : target < updated.length := by
        simpa [updated, subtractIntegerCoefficient] using within
      have outsideRest : target < start + 1 ∨
          start + 1 + rest.length ≤ target := by
        simp only [List.length_cons] at outside
        omega
      have different : start ≠ target := by
        simp only [List.length_cons] at outside
        omega
      change (subtractIntegerRow p updated rest (start + 1) lead remaining).get
        ⟨target, by rw [subtractIntegerRow_length]; exact updatedRange⟩ =
          values.get ⟨target, within⟩
      rw [ih updated (start + 1) remaining updatedRange outsideRest]
      dsimp [updated, subtractIntegerCoefficient]
      rw [List.getElem_set_of_ne different]

theorem subtractIntegerRow_get_inside (p : Nat)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length)
    (offset : Nat) (inside : offset < coefficients.length) :
    (subtractIntegerRow p values coefficients start lead fits).get
      ⟨start + offset, by rw [subtractIntegerRow_length]; omega⟩ =
      (values.get ⟨start + offset, by omega⟩ -
        lead * coefficients.get ⟨offset, inside⟩) % (p : Int) := by
  induction coefficients generalizing values start offset with
  | nil => simp at inside
  | cons coefficient rest ih =>
      let inRange : start < values.length := by simp at fits; omega
      let updated := subtractIntegerCoefficient p values start
        (lead * coefficient) inRange
      let remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractIntegerCoefficient] at fits ⊢
        omega
      cases offset with
      | zero =>
          have updatedRange : start < updated.length := by
            simpa [updated, subtractIntegerCoefficient] using inRange
          have untouched := subtractIntegerRow_get_outside p updated rest
            (start + 1) lead remaining start updatedRange (Or.inl (by omega))
          change (subtractIntegerRow p updated rest (start + 1) lead remaining).get
            ⟨start, by rw [subtractIntegerRow_length]; exact updatedRange⟩ = _
          rw [untouched]
          simp [updated, subtractIntegerCoefficient]
      | succ offset =>
          have inner : offset < rest.length := by simpa using inside
          have targetRange : start + 1 + offset < values.length := by
            simp at fits
            omega
          have updatedRange : start + 1 + offset < updated.length := by
            simpa [updated, subtractIntegerCoefficient] using targetRange
          have recurse := ih updated (start + 1) remaining offset inner
          have different : start ≠ start + 1 + offset := by omega
          have unchanged : updated.get ⟨start + 1 + offset, updatedRange⟩ =
              values.get ⟨start + 1 + offset, targetRange⟩ := by
            dsimp [updated, subtractIntegerCoefficient]
            rw [List.getElem_set_of_ne different]
          simp only [show start + (offset + 1) = start + 1 + offset by omega]
          change (subtractIntegerRow p updated rest (start + 1) lead remaining).get
            ⟨start + 1 + offset, by rw [subtractIntegerRow_length]; exact updatedRange⟩ = _
          rw [recurse, unchanged]
          simp

theorem subtractIntegerRow_cancels_leading_coefficient (p : Nat)
    [Fact (Nat.Prime p)] (values initial : List Int)
    (start : Nat) (lead inverseLead : Int)
    (fits : start + (initial ++ [lead]).length ≤ values.length)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let top := start + initial.length
    let factor := ((values.get ⟨top, by simp at fits; omega⟩) *
      inverseLead) % (p : Int)
    (subtractIntegerRow p values (initial ++ [lead]) start factor fits).get
      ⟨top, by rw [subtractIntegerRow_length]; simp at fits; omega⟩ = 0 := by
  let top := start + initial.length
  have topRange : top < values.length := by
    dsimp [top]
    simp at fits
    omega
  let topValue := values.get ⟨top, topRange⟩
  let factor := (topValue * inverseLead) % (p : Int)
  have inside : initial.length < (initial ++ [lead]).length := by simp
  have update := subtractIntegerRow_get_inside p values
    (initial ++ [lead]) start factor fits initial.length inside
  have last : (initial ++ [lead]).get ⟨initial.length, inside⟩ = lead := by
    simp
  rw [last] at update
  have factorCast : (factor : ZMod p) =
      (topValue : ZMod p) * (inverseLead : ZMod p) := by
    simp [factor]
  have cancellation : ((topValue - factor * lead : Int) : ZMod p) = 0 := by
    push_cast
    rw [factorCast]
    calc
      (topValue : ZMod p) -
          (topValue : ZMod p) * (inverseLead : ZMod p) *
            (lead : ZMod p) =
        (topValue : ZMod p) *
          (1 - (lead : ZMod p) * (inverseLead : ZMod p)) := by ring
      _ = 0 := by rw [inverseLaw]; ring
  have zeroResidue : (topValue - factor * lead) % (p : Int) = 0 :=
    Int.emod_eq_zero_of_dvd
      ((ZMod.intCast_zmod_eq_zero_iff_dvd _ _).1 cancellation)
  simpa [top, topValue, factor] using update.trans zeroResidue

theorem cast_subtractIntegerRow (p : Nat) (values coefficients : List Int)
    (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    castCoefficients p (subtractIntegerRow p values coefficients start lead fits) =
      subtractRow (castCoefficients p values) (castCoefficients p coefficients)
        start (lead : ZMod p)
        (by simpa [castCoefficients_length] using fits) := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := subtractIntegerCoefficient p values start
        (lead * coefficient) inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractIntegerCoefficient] at fits ⊢
        omega
      rw [subtractIntegerRow, subtractRow.eq_def]
      change castCoefficients p
          (subtractIntegerRow p updated rest (start + 1) lead remaining) = _
      rw [ih updated (start + 1) remaining]
      change subtractRow (castCoefficients p updated) (castCoefficients p rest)
        (start + 1) (lead : ZMod p) _ =
        subtractRow (subtractCoefficient (castCoefficients p values) start
          ((lead : ZMod p) * (coefficient : ZMod p))
          (by simpa [castCoefficients_length] using inRange))
          (castCoefficients p rest) (start + 1) (lead : ZMod p) _
      have mapped : castCoefficients p updated =
          subtractCoefficient (castCoefficients p values) start
            ((lead : ZMod p) * (coefficient : ZMod p))
            (by simpa [castCoefficients_length] using inRange) :=
        cast_subtractIntegerProduct p values start lead coefficient inRange
      simp only [mapped]

theorem fromCoefficients_cast_subtractIntegerRow (p : Nat)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    fromCoefficients (castCoefficients p
      (subtractIntegerRow p values coefficients start lead fits)) =
      fromCoefficients (castCoefficients p values) -
        C (lead : ZMod p) * X ^ start *
          fromCoefficients (castCoefficients p coefficients) := by
  rw [cast_subtractIntegerRow, fromCoefficients_subtractRow]

theorem integerFullRow_refines_eliminateAt (p : Nat)
    (values modulus : List Int) (degree index : Nat)
    (indexInRange : index < values.length)
    (rowFits : index - degree + modulus.length ≤ values.length) :
    fromCoefficients (castCoefficients p
      (subtractIntegerRow p values modulus (index - degree)
        (values.get ⟨index, indexInRange⟩) rowFits)) =
      eliminateAt (fromCoefficients (castCoefficients p modulus))
        degree index (fromCoefficients (castCoefficients p values)) := by
  rw [fromCoefficients_cast_subtractIntegerRow]
  rw [eliminateAt, fromCoefficients_coeff_in_range]
  rw [castCoefficients_get]
  all_goals simpa [castCoefficients_length] using indexInRange

noncomputable def integerDivisionSweep (p : Nat) (modulus : List Int)
    (degree : Nat) (modulusLength : modulus.length = degree + 1) :
    (count : Nat) → (values : List Int) →
      (quotient : (ZMod p)[X]) →
      (available : count ≤ values.length) → (ZMod p)[X] × List Int
  | 0, values, quotient, _ => (quotient, values)
  | index + 1, values, quotient, available =>
      if step : degree ≤ index then
        let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulus.length ≤ values.length := by
          rw [modulusLength]
          omega
        let lead := values.get ⟨index, indexInRange⟩
        let updated := subtractIntegerRow p values modulus (index - degree)
          lead rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        integerDivisionSweep p modulus degree modulusLength index updated
          (quotient + C (lead : ZMod p) * X ^ (index - degree)) nextAvailable
      else
        integerDivisionSweep p modulus degree modulusLength index values
          quotient (by omega)

theorem integerDivisionSweep_refines (p : Nat) (modulus values : List Int)
    (degree count : Nat) (modulusLength : modulus.length = degree + 1)
    (quotient : (ZMod p)[X]) (available : count ≤ values.length) :
    let result := integerDivisionSweep p modulus degree modulusLength
      count values quotient available
    let generic := divisionSweep
      (fromCoefficients (castCoefficients p modulus)) degree count
      (fromCoefficients (castCoefficients p values)) quotient
    result.1 = generic.1 ∧
      fromCoefficients (castCoefficients p result.2) = generic.2 := by
  induction count generalizing values quotient with
  | zero => simp [integerDivisionSweep, divisionSweep]
  | succ index ih =>
      rw [integerDivisionSweep, divisionSweep]
      split_ifs with step
      · let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulus.length ≤ values.length := by
          rw [modulusLength]
          omega
        let lead := values.get ⟨index, indexInRange⟩
        let updated := subtractIntegerRow p values modulus (index - degree)
          lead rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        have mappedValue : fromCoefficients (castCoefficients p updated) =
            eliminateAt (fromCoefficients (castCoefficients p modulus))
              degree index (fromCoefficients (castCoefficients p values)) :=
          integerFullRow_refines_eliminateAt p values modulus degree index
            indexInRange rowFits
        have mappedLead : (lead : ZMod p) =
            (fromCoefficients (castCoefficients p values)).coeff index := by
          rw [fromCoefficients_coeff_in_range, castCoefficients_get]
          all_goals simpa [castCoefficients_length] using indexInRange
        dsimp only
        rw [← mappedValue, ← mappedLead]
        exact ih updated
          (quotient + C (lead : ZMod p) * X ^ (index - degree))
          nextAvailable
      · exact ih values quotient (by omega)

/-- The quotient-array assignment in both hosts, with the descending loop's
unused-cell invariant made explicit. The array retains its allocated length. -/
noncomputable def integerDivisionArraySweep (p : Nat) (modulus : List Int)
    (degree : Nat) (modulusLength : modulus.length = degree + 1) :
    (count : Nat) → (values quotient : List Int) →
      (available : count ≤ values.length) →
      (space : count - degree ≤ quotient.length) →
      (unused : ∀ index (inRange : index < quotient.length),
        index < count - degree → quotient.get ⟨index, inRange⟩ = 0) →
      List Int × List Int
  | 0, values, quotient, _, _, _ => (quotient, values)
  | index + 1, values, quotient, available, space, unused =>
      if step : degree ≤ index then
        let offset := index - degree
        let inRange : index < values.length := by omega
        let rowFits : offset + modulus.length ≤ values.length := by
          dsimp [offset]
          rw [modulusLength]
          omega
        let quotientRange : offset < quotient.length := by
          dsimp [offset]
          omega
        let lead := values.get ⟨index, inRange⟩
        let updated := subtractIntegerRow p values modulus offset lead rowFits
        let nextQuotient := quotient.set offset lead
        let nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        let nextSpace : index - degree ≤ nextQuotient.length := by
          simpa [nextQuotient] using (by omega : index - degree ≤ quotient.length)
        let nextUnused : ∀ position (within : position < nextQuotient.length),
            position < index - degree →
              nextQuotient.get ⟨position, within⟩ = 0 := by
          intro position within below
          have oldRange : position < quotient.length := by
            simpa [nextQuotient] using within
          have oldZero := unused position oldRange (by dsimp [offset] at *; omega)
          have different : offset ≠ position := by dsimp [offset]; omega
          simpa only [List.get_eq_getElem] using
            (show nextQuotient[position] = 0 by
              rw [List.getElem_set_of_ne different]
              exact oldZero)
        integerDivisionArraySweep p modulus degree modulusLength index
          updated nextQuotient nextAvailable nextSpace nextUnused
      else
        integerDivisionArraySweep p modulus degree modulusLength index
          values quotient (by omega) (by omega)
          (by intro position within below; exact unused position within (by omega))

theorem integerDivisionArraySweep_refines (p : Nat)
    (modulus values quotient : List Int) (degree count : Nat)
    (modulusLength : modulus.length = degree + 1)
    (available : count ≤ values.length)
    (space : count - degree ≤ quotient.length)
    (unused : ∀ index (inRange : index < quotient.length),
      index < count - degree → quotient.get ⟨index, inRange⟩ = 0) :
    let source := integerDivisionArraySweep p modulus degree modulusLength
      count values quotient available space unused
    let generic := integerDivisionSweep p modulus degree modulusLength
      count values (fromCoefficients (castCoefficients p quotient)) available
    fromCoefficients (castCoefficients p source.1) = generic.1 ∧
      source.2 = generic.2 := by
  induction count generalizing values quotient with
  | zero => simp [integerDivisionArraySweep, integerDivisionSweep]
  | succ index ih =>
      rw [integerDivisionArraySweep, integerDivisionSweep]
      split_ifs with step
      · let offset := index - degree
        let inRange : index < values.length := by omega
        let quotientRange : offset < quotient.length := by
          dsimp [offset]
          omega
        let lead := values.get ⟨index, inRange⟩
        have emptyCell : quotient.get ⟨offset, quotientRange⟩ = 0 :=
          unused offset quotientRange (by dsimp [offset]; omega)
        have assigned := fromCoefficients_cast_set_zero p quotient offset
          lead quotientRange emptyCell
        let updated := subtractIntegerRow p values modulus offset lead
          (by dsimp [offset]; rw [modulusLength]; omega)
        let nextQuotient := quotient.set offset lead
        have nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        have nextSpace : index - degree ≤ nextQuotient.length := by
          simpa [nextQuotient] using (by omega : index - degree ≤ quotient.length)
        have nextUnused : ∀ position (within : position < nextQuotient.length),
            position < index - degree →
              nextQuotient.get ⟨position, within⟩ = 0 := by
          intro position within below
          have oldRange : position < quotient.length := by
            simpa [nextQuotient] using within
          have oldZero := unused position oldRange (by dsimp [offset] at *; omega)
          have different : offset ≠ position := by dsimp [offset]; omega
          simpa only [List.get_eq_getElem] using
            (show nextQuotient[position] = 0 by
              rw [List.getElem_set_of_ne different]
              exact oldZero)
        have recursive := ih updated nextQuotient nextAvailable nextSpace
          nextUnused
        dsimp only [nextQuotient] at recursive
        rw [assigned] at recursive
        exact recursive
      · exact ih values quotient (by omega) (by omega)
          (by intro position within below; exact unused position within (by omega))

def integerArraySweep (p : Nat) (modulusLow : List Int) (degree : Nat) :
    (count : Nat) → (values : List Int) →
      (available : count ≤ values.length) →
      (lowLength : modulusLow.length = degree) → List Int
  | 0, values, _, _ => values
  | index + 1, values, available, lowLength =>
      if step : degree ≤ index then
        let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulusLow.length ≤ values.length := by
          rw [lowLength]
          omega
        let updated := subtractIntegerRow p values modulusLow (index - degree)
          (values.get ⟨index, indexInRange⟩) rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        integerArraySweep p modulusLow degree index updated nextAvailable lowLength
      else
        integerArraySweep p modulusLow degree index values (by omega) lowLength

theorem cast_integerArraySweep (p : Nat) (modulusLow values : List Int)
    (degree count : Nat) (available : count ≤ values.length)
    (lowLength : modulusLow.length = degree) :
    castCoefficients p
      (integerArraySweep p modulusLow degree count values available lowLength) =
      arraySweep (castCoefficients p modulusLow) degree count
        (castCoefficients p values)
        (by simpa [castCoefficients_length] using available)
        (by simpa [castCoefficients_length] using lowLength) := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      rw [integerArraySweep, arraySweep]
      split_ifs with step
      · let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulusLow.length ≤ values.length := by
          rw [lowLength]
          omega
        let updated := subtractIntegerRow p values modulusLow (index - degree)
          (values.get ⟨index, indexInRange⟩) rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractIntegerRow_length]
          omega
        change castCoefficients p
          (integerArraySweep p modulusLow degree index updated nextAvailable
            lowLength) = _
        rw [ih updated nextAvailable]
        have mappedRow : castCoefficients p updated =
            subtractRow (castCoefficients p values) (castCoefficients p modulusLow)
              (index - degree)
              ((values.get ⟨index, indexInRange⟩ : Int) : ZMod p)
              (by simpa [castCoefficients_length] using rowFits) :=
          cast_subtractIntegerRow p values modulusLow (index - degree)
            (values.get ⟨index, indexInRange⟩) rowFits
        simp only [mappedRow, ← castCoefficients_get p values index indexInRange]
      · exact ih values (by omega)

/-- The literal Python/C# outer-loop branch skips a row when the stored
    integer high coefficient is zero. -/
def integerArraySweepSkip (p : Nat) (modulusLow : List Int) (degree : Nat) :
    (count : Nat) → (values : List Int) →
      (available : count ≤ values.length) →
      (lowLength : modulusLow.length = degree) → List Int
  | 0, values, _, _ => values
  | index + 1, values, available, lowLength =>
      if step : degree ≤ index then
        let indexInRange : index < values.length := by omega
        let lead := values.get ⟨index, indexInRange⟩
        if zero : lead = 0 then
          integerArraySweepSkip p modulusLow degree index values
            (by omega) lowLength
        else
          let rowFits : index - degree + modulusLow.length ≤ values.length := by
            rw [lowLength]
            omega
          let updated := subtractIntegerRow p values modulusLow
            (index - degree) lead rowFits
          let nextAvailable : index ≤ updated.length := by
            rw [subtractIntegerRow_length]
            omega
          integerArraySweepSkip p modulusLow degree index updated
            nextAvailable lowLength
      else
        integerArraySweepSkip p modulusLow degree index values
          (by omega) lowLength

theorem cast_integerArraySweepSkip (p : Nat) (modulusLow values : List Int)
    (degree count : Nat) (available : count ≤ values.length)
    (lowLength : modulusLow.length = degree) :
    castCoefficients p
      (integerArraySweepSkip p modulusLow degree count values available lowLength) =
      arraySweep (castCoefficients p modulusLow) degree count
        (castCoefficients p values)
        (by simpa [castCoefficients_length] using available)
        (by simpa [castCoefficients_length] using lowLength) := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      rw [integerArraySweepSkip, arraySweep]
      split_ifs with step
      · by_cases zero : values.get ⟨index, by omega⟩ = 0
        · have castZero :
              ((values.get ⟨index, by omega⟩ : Int) : ZMod p) = 0 := by
            rw [zero]
            simp
          have castZeroField :
              (castCoefficients p values).get ⟨index,
                by simpa [castCoefficients_length] using
                  (by omega : index < values.length)⟩ = 0 := by
            rw [castCoefficients_get]
            exact castZero
          simp only [dite_eq_left zero]
          simpa only [castZeroField, subtractRow_zero] using
            (ih values (by omega))
        · simp only [dite_eq_right zero]
          let rowFits : index - degree + modulusLow.length ≤ values.length := by
            rw [lowLength]
            omega
          let updated := subtractIntegerRow p values modulusLow
            (index - degree) (values.get ⟨index, by omega⟩) rowFits
          have mappedRow : castCoefficients p updated =
              subtractRow (castCoefficients p values)
                (castCoefficients p modulusLow) (index - degree)
                ((values.get ⟨index, by omega⟩ : Int) : ZMod p)
                (by simpa [castCoefficients_length] using rowFits) :=
            cast_subtractIntegerRow p values modulusLow (index - degree)
              (values.get ⟨index, by omega⟩) rowFits
          simpa only [mappedRow,
            ← castCoefficients_get p values index (by omega)] using
            (ih updated (by rw [subtractIntegerRow_length]; omega))
      · exact ih values (by omega)

def integerArrayResult (p : Nat) (modulusLow values : List Int) : List Int :=
  (integerArraySweep p modulusLow modulusLow.length values.length values
    (le_refl values.length) rfl).take modulusLow.length

theorem cast_integerArrayResult (p : Nat) (modulusLow values : List Int) :
    castCoefficients p (integerArrayResult p modulusLow values) =
      arrayResult (castCoefficients p modulusLow) (castCoefficients p values) := by
  rw [integerArrayResult, castCoefficients_take, cast_integerArraySweep]
  simp only [arrayResult, castCoefficients_length]

def integerArrayResultSkip (p : Nat)
    (modulusLow values : List Int) : List Int :=
  (integerArraySweepSkip p modulusLow modulusLow.length values.length values
    (le_refl values.length) rfl).take modulusLow.length

theorem cast_integerArrayResultSkip (p : Nat)
    (modulusLow values : List Int) :
    castCoefficients p (integerArrayResultSkip p modulusLow values) =
      arrayResult (castCoefficients p modulusLow)
        (castCoefficients p values) := by
  rw [integerArrayResultSkip, castCoefficients_take,
    cast_integerArraySweepSkip]
  simp only [arrayResult, castCoefficients_length]

theorem cast_integerArrayResultSkip_eq (p : Nat)
    (modulusLow values : List Int) :
    castCoefficients p (integerArrayResultSkip p modulusLow values) =
      castCoefficients p (integerArrayResult p modulusLow values) := by
  rw [cast_integerArrayResultSkip, cast_integerArrayResult]

def trimIntegerHighZeros : List Int → List Int
  | [] => []
  | coefficient :: rest =>
      let trimmed := trimIntegerHighZeros rest
      if coefficient = 0 ∧ trimmed = [] then [] else coefficient :: trimmed

theorem trimIntegerHighZeros_append_zero (values : List Int) :
    trimIntegerHighZeros (values ++ [0]) = trimIntegerHighZeros values := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [List.cons_append, trimIntegerHighZeros, ih]

theorem trimIntegerHighZeros_idempotent (values : List Int) :
    trimIntegerHighZeros (trimIntegerHighZeros values) =
      trimIntegerHighZeros values := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [trimIntegerHighZeros]
      split_ifs with removed
      · simp [trimIntegerHighZeros]
      · simp only [trimIntegerHighZeros, ih]
        simp [removed]

theorem trimIntegerHighZeros_length_le (values : List Int) :
    (trimIntegerHighZeros values).length ≤ values.length := by
  induction values with
  | nil => simp [trimIntegerHighZeros]
  | cons coefficient rest ih =>
      simp only [trimIntegerHighZeros]
      split_ifs
      · simp
      · simp only [List.length_cons]
        omega

theorem trimIntegerHighZeros_append_zero_shorter (values : List Int) :
    (trimIntegerHighZeros (values ++ [0])).length < (values ++ [0]).length := by
  rw [trimIntegerHighZeros_append_zero]
  have bound := trimIntegerHighZeros_length_le values
  simp only [List.length_append, List.length_singleton]
  omega

/-- A nonmonic division row ending at the current leading coefficient always
creates a literal trailing zero, so the hosts' trim strictly reduces length. -/
theorem subtractIntegerRow_trim_strictly_shorter (p : Nat)
    [Fact (Nat.Prime p)] (values initial : List Int)
    (start : Nat) (lead inverseLead : Int)
    (atEnd : start + (initial ++ [lead]).length = values.length)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let top := start + initial.length
    let factor := ((values.get ⟨top, by simp at atEnd; omega⟩) *
      inverseLead) % (p : Int)
    let updated := subtractIntegerRow p values (initial ++ [lead]) start factor
      (by omega)
    (trimIntegerHighZeros updated).length < values.length := by
  let top := start + initial.length
  have topRange : top < values.length := by
    dsimp [top]
    simp at atEnd
    omega
  let factor := ((values.get ⟨top, topRange⟩) * inverseLead) % (p : Int)
  have fits : start + (initial ++ [lead]).length ≤ values.length := by
    omega
  let updated := subtractIntegerRow p values (initial ++ [lead]) start factor fits
  have updatedLength : updated.length = values.length :=
    subtractIntegerRow_length p values (initial ++ [lead]) start factor fits
  have updatedNonempty : updated ≠ [] := by
    intro empty
    have positive : 0 < values.length := by simp at atEnd; omega
    simp [empty] at updatedLength
    omega
  have topIsLast : top = updated.length - 1 := by
    dsimp [top]
    rw [updatedLength]
    simp at atEnd
    omega
  have canceled := subtractIntegerRow_cancels_leading_coefficient p values
    initial start lead inverseLead fits inverseLaw
  change updated.get ⟨top, by rw [updatedLength]; exact topRange⟩ = 0
    at canceled
  have lastZero : updated.getLast updatedNonempty = 0 := by
    rw [List.getLast_eq_getElem]
    simpa only [topIsLast, List.get_eq_getElem] using canceled
  have decomposition := List.dropLast_append_getLast updatedNonempty
  rw [lastZero] at decomposition
  have shorter := trimIntegerHighZeros_append_zero_shorter updated.dropLast
  rw [decomposition] at shorter
  exact lt_of_lt_of_eq shorter updatedLength

theorem fromCoefficients_cast_trimIntegerHighZeros (p : Nat) (values : List Int) :
    fromCoefficients (castCoefficients p (trimIntegerHighZeros values)) =
      fromCoefficients (castCoefficients p values) := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [trimIntegerHighZeros]
      split_ifs with removed
      · obtain ⟨zeroCoefficient, emptyRest⟩ := removed
        have restZero : fromCoefficients (castCoefficients p rest) = 0 := by
          rw [← ih, emptyRest, castCoefficients, fromCoefficients_empty]
        simp [zeroCoefficient, castCoefficients, fromCoefficients_cons,
          restZero, fromCoefficients_empty]
      · simp only [castCoefficients, fromCoefficients_cons, ih]

/-- Source-shaped nonmonic division: a fixed quotient array, a dynamically
trimmed remainder, and the exact `% p` factor used in Python and C#. -/
noncomputable def integerDynamicDivision (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    (values quotient : List Int) →
      (space : values.length - initial.length ≤ quotient.length) →
      (unused : ∀ index (within : index < quotient.length),
        index < values.length - initial.length →
          quotient.get ⟨index, within⟩ = 0) →
      List Int × List Int
  | values, quotient, space, unused =>
      if enough : initial.length + 1 ≤ values.length then
        let offset := values.length - (initial.length + 1)
        let atEnd : offset + (initial ++ [lead]).length = values.length := by
          simp [offset]
          omega
        let top := offset + initial.length
        let topRange : top < values.length := by
          simp only [List.length_append, List.length_singleton] at atEnd
          dsimp [top]
          omega
        let factor := (values.get ⟨top, topRange⟩ * inverseLead) % (p : Int)
        let updated := subtractIntegerRow p values (initial ++ [lead]) offset
          factor (by omega)
        let reduced := trimIntegerHighZeros updated
        let shorter : reduced.length < values.length :=
          subtractIntegerRow_trim_strictly_shorter p values initial offset lead
            inverseLead atEnd inverseLaw
        let quotientRange : offset < quotient.length := by
          dsimp [offset]
          omega
        let nextQuotient := quotient.set offset factor
        let nextSpace : reduced.length - initial.length ≤ nextQuotient.length := by
          simp [nextQuotient]
          omega
        let nextUnused : ∀ index (within : index < nextQuotient.length),
            index < reduced.length - initial.length →
              nextQuotient.get ⟨index, within⟩ = 0 := by
          intro index within below
          have oldRange : index < quotient.length := by
            simpa [nextQuotient] using within
          have oldZero := unused index oldRange (by omega)
          have different : offset ≠ index := by dsimp [offset]; omega
          simpa only [List.get_eq_getElem] using
            (show nextQuotient[index] = 0 by
              rw [List.getElem_set_of_ne different]
              exact oldZero)
        integerDynamicDivision p initial lead inverseLead inverseLaw reduced
          nextQuotient nextSpace nextUnused
      else (quotient, values)
termination_by values quotient _ _ => values.length
decreasing_by
  exact shorter

theorem integerDynamicDivision_remainder_short (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (values quotient : List Int)
    (space : values.length - initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0) :
    (integerDynamicDivision p initial lead inverseLead inverseLaw values
      quotient space unused).2.length < (initial ++ [lead]).length := by
  fun_induction integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused <;> simp_all

theorem integerDynamicDivision_reconstructs (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (values quotient : List Int)
    (space : values.length - initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0) :
    let result := integerDynamicDivision p initial lead inverseLead inverseLaw
      values quotient space unused
    let divisor := fromCoefficients (castCoefficients p (initial ++ [lead]))
    fromCoefficients (castCoefficients p result.2) +
        divisor * fromCoefficients (castCoefficients p result.1) =
      fromCoefficients (castCoefficients p values) +
        divisor * fromCoefficients (castCoefficients p quotient) := by
  fun_induction integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd
      top topRange factor updated reduced shorter quotientRange nextQuotient
      nextSpace nextUnused _ _ ih =>
      have emptyCell : sourceQuotient.get ⟨offset, quotientRange⟩ = 0 :=
        sourceUnused offset quotientRange (by dsimp [offset]; omega)
      have quotientStep := fromCoefficients_cast_set_zero p sourceQuotient
        offset factor quotientRange emptyCell
      have rowStep := fromCoefficients_cast_subtractIntegerRow p sourceValues
        (initial ++ [lead]) offset factor atEnd.le
      have trimStep := fromCoefficients_cast_trimIntegerHighZeros p updated
      dsimp only at ih ⊢
      rw [ih, trimStep, rowStep, quotientStep]
      ring
  | case2 => rfl

theorem integerDynamicDivision_remainder_trimmed (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (values quotient : List Int)
    (space : values.length - initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0)
    (canonical : trimIntegerHighZeros values = values) :
    let result := integerDynamicDivision p initial lead inverseLead inverseLaw
      values quotient space unused
    trimIntegerHighZeros result.2 = result.2 := by
  fun_induction integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd
      top topRange factor updated reduced shorter quotientRange nextQuotient
      nextSpace nextUnused _ _ ih =>
      exact ih (by simpa [reduced] using trimIntegerHighZeros_idempotent updated)
  | case2 => exact canonical

def canonicalIntegerArrayResult (p : Nat)
    (modulusLow values : List Int) : List Int :=
  trimIntegerHighZeros (integerArrayResult p modulusLow values)

def reduceIntegerCoefficients (p : Nat) (values : List Int) : List Int :=
  values.map (fun coefficient => coefficient % (p : Int))

/-- Canonical source array representation before a polynomial Euclid step. -/
def normalizeFieldArray (p : Nat) (values : List Int) : List Int :=
  trimIntegerHighZeros (reduceIntegerCoefficients p values)

theorem normalizeFieldArray_length_le (p : Nat) (values : List Int) :
    (normalizeFieldArray p values).length ≤ values.length := by
  exact (trimIntegerHighZeros_length_le _).trans
    (by simp [reduceIntegerCoefficients])

theorem normalizeFieldArray_lead_nonzero (p : Nat)
    [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : normalizeFieldArray p values ≠ []) :
    ((normalizeFieldArray p values).getLast nonempty : ZMod p) ≠ 0 := by
  induction values with
  | nil => simp [normalizeFieldArray, reduceIntegerCoefficients,
      trimIntegerHighZeros] at nonempty
  | cons value rest ih =>
    let tail := normalizeFieldArray p rest
    have normalized : normalizeFieldArray p (value :: rest) =
        if value % (p : Int) = 0 ∧ tail = [] then []
        else value % (p : Int) :: tail := by
      rfl
    by_cases tailEmpty : tail = []
    · by_cases valueZero : value % (p : Int) = 0
      · simp [normalized, tailEmpty, valueZero] at nonempty
      · have residueNonzero :
          ((value % (p : Int) : Int) : ZMod p) ≠ 0 := by
          intro castZero
          have divides := (ZMod.intCast_zmod_eq_zero_iff_dvd _ p).1 castZero
          exact valueZero (by simpa using Int.emod_eq_zero_of_dvd divides)
        simpa [normalized, tailEmpty, valueZero] using residueNonzero
    · have tailLead := ih tailEmpty
      simpa [normalized, tailEmpty] using tailLead

theorem cast_reduceIntegerCoefficients (p : Nat) (values : List Int) :
    castCoefficients p (reduceIntegerCoefficients p values) =
      castCoefficients p values := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      change ((((coefficient % (p : Int) : Int) : ZMod p) ::
          castCoefficients p (reduceIntegerCoefficients p rest)) =
        (coefficient : ZMod p) :: castCoefficients p rest)
      rw [cast_mod, ih]

theorem fromCoefficients_cast_replicate_zero (p n : Nat) :
    fromCoefficients (castCoefficients p (List.replicate n (0 : Int))) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih =>
      rw [List.replicate_succ, castCoefficients, fromCoefficients_cons, ih]
      simp

def multiplyIntegerLoops (p : Nat) : List Int → List Int → List Int
  | [], _ => []
  | _, [] => []
  | first :: rest, second :: others =>
      let left := first :: rest
      let right := second :: others
      let values := List.replicate (left.length + right.length - 1) (0 : Int)
      let fits : 0 + left.length + right.length ≤ values.length + 1 := by
        simp [values, left, right]
        omega
      trimIntegerHighZeros
        (reduceIntegerCoefficients p
          (accumulateIntegerRows values left right 0 fits))

theorem multiplyIntegerLoops_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (multiplyIntegerLoops p left right)) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  cases left with
  | nil => simp [multiplyIntegerLoops, castCoefficients,
      fromCoefficients_empty]
  | cons first rest =>
      cases right with
      | nil => simp [multiplyIntegerLoops, castCoefficients,
          fromCoefficients_empty]
      | cons second others =>
          rw [multiplyIntegerLoops, fromCoefficients_cast_trimIntegerHighZeros,
            cast_reduceIntegerCoefficients,
            fromCoefficients_cast_accumulateIntegerRows]
          simp [fromCoefficients_cast_replicate_zero]

def multiplyIntegerLoopsSkip (p : Nat) : List Int → List Int → List Int
  | [], _ => []
  | _, [] => []
  | first :: rest, second :: others =>
      let left := first :: rest
      let right := second :: others
      let values := List.replicate (left.length + right.length - 1) (0 : Int)
      let fits : 0 + left.length + right.length ≤ values.length + 1 := by
        simp [values, left, right]
        omega
      trimIntegerHighZeros
        (reduceIntegerCoefficients p
          (accumulateIntegerRowsSkip values left right 0 fits))

theorem multiplyIntegerLoopsSkip_eq (p : Nat) (left right : List Int) :
    multiplyIntegerLoopsSkip p left right = multiplyIntegerLoops p left right := by
  cases left with
  | nil => rfl
  | cons first rest =>
      cases right with
      | nil => rfl
      | cons second others =>
          rw [multiplyIntegerLoopsSkip, multiplyIntegerLoops]
          rw [accumulateIntegerRowsSkip_eq]

theorem multiplyIntegerLoopsSkip_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (multiplyIntegerLoopsSkip p left right)) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  rw [multiplyIntegerLoopsSkip_eq, multiplyIntegerLoops_correct]

def normalizeIntegerCoefficients (p : Nat) (values : List Int)
    (inverseLead : Int) : List Int :=
  values.map (fun coefficient => (coefficient * inverseLead) % (p : Int))

theorem cast_normalizeIntegerCoefficients (p : Nat) (values : List Int)
    (inverseLead : Int) :
    castCoefficients p (normalizeIntegerCoefficients p values inverseLead) =
      (castCoefficients p values).map
        (fun coefficient => coefficient * (inverseLead : ZMod p)) := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      change (((coefficient * inverseLead) % (p : Int) : Int) : ZMod p) ::
          castCoefficients p (normalizeIntegerCoefficients p rest inverseLead) =
        ((coefficient : ZMod p) * (inverseLead : ZMod p)) ::
          (castCoefficients p rest).map
            (fun value => value * (inverseLead : ZMod p))
      simp [ih]

def addIntegerLists (p : Nat) : List Int → List Int → List Int
  | [], right => right
  | left, [] => left
  | first :: left, second :: right =>
      ((first + second) % (p : Int)) :: addIntegerLists p left right

theorem cast_addIntegerLists (p : Nat) (left right : List Int) :
    castCoefficients p (addIntegerLists p left right) =
      addCoefficientLists (castCoefficients p left) (castCoefficients p right) := by
  induction left generalizing right with
  | nil => rfl
  | cons first left ih =>
      cases right with
      | nil => rfl
      | cons second right =>
          change (((first + second) % (p : Int) : Int) : ZMod p) ::
              castCoefficients p (addIntegerLists p left right) =
            ((first : ZMod p) + (second : ZMod p)) ::
              addCoefficientLists (castCoefficients p left)
                (castCoefficients p right)
          simp [ih]

def multiplyIntegerLists (p : Nat) : List Int → List Int → List Int
  | [], _ => []
  | first :: left, right =>
      addIntegerLists p (normalizeIntegerCoefficients p right first)
        (0 :: multiplyIntegerLists p left right)

theorem cast_multiplyIntegerLists (p : Nat) (left right : List Int) :
    castCoefficients p (multiplyIntegerLists p left right) =
      multiplyCoefficientLists (castCoefficients p left)
        (castCoefficients p right) := by
  induction left with
  | nil => rfl
  | cons first left ih =>
      rw [multiplyIntegerLists, cast_addIntegerLists,
        cast_normalizeIntegerCoefficients]
      simp only [castCoefficients, Int.cast_zero]
      change addCoefficientLists
          ((castCoefficients p right).map
            (fun coefficient => coefficient * (first : ZMod p)))
          ((0 : ZMod p) :: castCoefficients p (multiplyIntegerLists p left right)) =
        multiplyCoefficientLists
          ((first : ZMod p) :: castCoefficients p left)
          (castCoefficients p right)
      rw [ih]
      rfl

theorem integerPolynomialAdd_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (addIntegerLists p left right)) =
      fromCoefficients (castCoefficients p left) +
        fromCoefficients (castCoefficients p right) := by
  rw [cast_addIntegerLists, fromCoefficients_addCoefficientLists]

theorem integerPolynomialMultiply_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (multiplyIntegerLists p left right)) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  rw [cast_multiplyIntegerLists, fromCoefficients_multiplyCoefficientLists]

def sourceIntegerAdd (p : Nat) (left right : List Int) : List Int :=
  trimIntegerHighZeros
    (reduceIntegerCoefficients p (addIntegerLists p left right))

theorem sourceIntegerAdd_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p (sourceIntegerAdd p left right)) =
      fromCoefficients (castCoefficients p left) +
        fromCoefficients (castCoefficients p right) := by
  rw [sourceIntegerAdd, fromCoefficients_cast_trimIntegerHighZeros,
    cast_reduceIntegerCoefficients, integerPolynomialAdd_correct]

def sourceIntegerNeg (p : Nat) (values : List Int) : List Int :=
  trimIntegerHighZeros
    (reduceIntegerCoefficients p (values.map (fun coefficient => -coefficient)))

theorem sourceIntegerNeg_correct (p : Nat) (values : List Int) :
    fromCoefficients (castCoefficients p (sourceIntegerNeg p values)) =
      -fromCoefficients (castCoefficients p values) := by
  induction values with
  | nil => simp [sourceIntegerNeg, reduceIntegerCoefficients,
      trimIntegerHighZeros, castCoefficients, fromCoefficients_empty]
  | cons coefficient rest ih =>
      rw [sourceIntegerNeg, fromCoefficients_cast_trimIntegerHighZeros,
        cast_reduceIntegerCoefficients]
      rw [List.map_cons, castCoefficients, Int.cast_neg]
      change fromCoefficients ((-coefficient : ZMod p) ::
        castCoefficients p (rest.map fun value => -value)) = _
      rw [fromCoefficients_cons, castCoefficients, fromCoefficients_cons]
      have tail : fromCoefficients
          (castCoefficients p (rest.map fun value => -value)) =
          -fromCoefficients (castCoefficients p rest) := by
        simpa [sourceIntegerNeg, fromCoefficients_cast_trimIntegerHighZeros,
          cast_reduceIntegerCoefficients] using ih
      rw [tail]
      simp only [map_neg]
      ring

def sourceIntegerDifference (p : Nat) (left right : List Int) : List Int :=
  sourceIntegerAdd p left (sourceIntegerNeg p right)

theorem sourceIntegerDifference_correct (p : Nat) (left right : List Int) :
    fromCoefficients (castCoefficients p
      (sourceIntegerDifference p left right)) =
      fromCoefficients (castCoefficients p left) -
        fromCoefficients (castCoefficients p right) := by
  rw [sourceIntegerDifference, sourceIntegerAdd_correct,
    sourceIntegerNeg_correct]
  ring

noncomputable def castTagged (p : Nat) (value : Tagged (List Int)) :
    Tagged (ZMod p)[X] :=
  ⟨fromCoefficients (castCoefficients p value.coefficient), value.usesY⟩

def sourceTaggedMul (p : Nat) (f : List Int)
    (left right : Tagged (List Int)) : Tagged (List Int) :=
  let coefficients := multiplyIntegerLoopsSkip p left.coefficient right.coefficient
  if left.usesY then
    if right.usesY then
      ⟨multiplyIntegerLoopsSkip p coefficients f, false⟩
    else ⟨coefficients, true⟩
  else ⟨coefficients, right.usesY⟩

theorem cast_sourceTaggedMul (p : Nat) (f : List Int)
    (left right : Tagged (List Int)) :
    castTagged p (sourceTaggedMul p f left right) =
      tagMul (fromCoefficients (castCoefficients p f))
        (castTagged p left) (castTagged p right) := by
  cases left with | mk left useLeft =>
    cases right with | mk right useRight =>
      cases useLeft <;> cases useRight <;>
        simp [sourceTaggedMul, castTagged, tagMul,
          multiplyIntegerLoopsSkip_correct]

def sourceTaggedCube (p : Nat) (f : List Int)
    (value : Tagged (List Int)) : Tagged (List Int) :=
  sourceTaggedMul p f (sourceTaggedMul p f value value) value

theorem cast_sourceTaggedCube (p : Nat) (f : List Int)
    (value : Tagged (List Int)) :
    castTagged p (sourceTaggedCube p f value) =
      tagCube (fromCoefficients (castCoefficients p f))
        (castTagged p value) := by
  rw [sourceTaggedCube, cast_sourceTaggedMul,
    cast_sourceTaggedMul]
  rfl

def sourceTaggedDifference (p : Nat)
    (left right : Tagged (List Int)) : Option (Tagged (List Int)) :=
  if left.usesY = right.usesY then
    some ⟨sourceIntegerDifference p left.coefficient right.coefficient,
      left.usesY⟩
  else none

theorem cast_sourceTaggedDifference (p : Nat)
    (left right : Tagged (List Int)) :
    (sourceTaggedDifference p left right).map (castTagged p) =
      tagDifference (castTagged p left) (castTagged p right) := by
  cases left with | mk left useLeft =>
    cases right with | mk right useRight =>
      cases useLeft <;> cases useRight <;>
        simp [sourceTaggedDifference, castTagged, tagDifference,
          sourceIntegerDifference_correct]

def sourceTaggedOddStep (p : Nat) (f : List Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) : Tagged (List Int) :=
  (sourceTaggedDifference p
    (sourceTaggedMul p f (psi (m + 2))
      (sourceTaggedCube p f (psi m)))
    (sourceTaggedMul p f (psi (m - 1))
      (sourceTaggedCube p f (psi (m + 1))))).getD ⟨[], false⟩

theorem cast_sourceTaggedOddStep (p : Nat) (f : List Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) :
    let curve := fromCoefficients (castCoefficients p f)
    castTagged p (sourceTaggedOddStep p f psi m) =
      (tagDifference
        (tagMul curve (castTagged p (psi (m + 2)))
          (tagCube curve (castTagged p (psi m))))
        (tagMul curve (castTagged p (psi (m - 1)))
          (tagCube curve (castTagged p (psi (m + 1)))))).getD ⟨0, false⟩ := by
  dsimp only
  unfold sourceTaggedOddStep
  have zeroCast : castTagged p (Tagged.mk [] false) =
      (Tagged.mk 0 false : Tagged (ZMod p)[X]) := by
    simp [castTagged, castCoefficients, fromCoefficients_empty]
  rw [← zeroCast,
    ← (Option.getD_map (castTagged p) (Tagged.mk [] false) _),
    cast_sourceTaggedDifference,
    cast_sourceTaggedMul, cast_sourceTaggedCube,
    cast_sourceTaggedMul, cast_sourceTaggedCube]

theorem cast_sourceTaggedOddStep_short (p : Nat) (f : List Int)
    (a b : ZMod p) (psi : ℤ → Tagged (List Int)) (m : ℤ)
    (curve : fromCoefficients (castCoefficients p f) = cubic a b) :
    castTagged p (sourceTaggedOddStep p f psi m) =
      hostOddStep a b (fun index => castTagged p (psi index)) m := by
  simpa [hostOddStep, curve] using cast_sourceTaggedOddStep p f psi m

def sourceTaggedEvenNumerator (p : Nat) (f : List Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) :
    Option (Tagged (List Int)) :=
  (sourceTaggedDifference p
    (sourceTaggedMul p f (psi (m + 2))
      (sourceTaggedMul p f (psi (m - 1)) (psi (m - 1))))
    (sourceTaggedMul p f (psi (m - 2))
      (sourceTaggedMul p f (psi (m + 1)) (psi (m + 1))))).map
    (sourceTaggedMul p f (psi m))

theorem cast_sourceTaggedEvenNumerator (p : Nat) (f : List Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) :
    (sourceTaggedEvenNumerator p f psi m).map (castTagged p) =
      tagEvenNumerator (fromCoefficients (castCoefficients p f))
        (fun index => castTagged p (psi index)) m := by
  unfold sourceTaggedEvenNumerator tagEvenNumerator
  simp only [Option.map_map]
  have comp : castTagged p ∘ sourceTaggedMul p f (psi m) =
      tagMul (fromCoefficients (castCoefficients p f))
        (castTagged p (psi m)) ∘ castTagged p := by
    funext value
    exact cast_sourceTaggedMul p f (psi m) value
  rw [comp, ← Option.map_map, cast_sourceTaggedDifference,
    cast_sourceTaggedMul, cast_sourceTaggedMul,
    cast_sourceTaggedMul, cast_sourceTaggedMul]

theorem cast_sourceTaggedEvenNumerator_short (p : Nat) (f : List Int)
    (a b : ZMod p) (psi : ℤ → Tagged (List Int)) (m : ℤ)
    (curve : fromCoefficients (castCoefficients p f) = cubic a b) :
    (sourceTaggedEvenNumerator p f psi m).map (castTagged p) =
      tagEvenNumerator (cubic a b)
        (fun index => castTagged p (psi index)) m := by
  simpa [curve] using cast_sourceTaggedEvenNumerator p f psi m

theorem shortCubic_coefficients (p : Nat) (a b : Int) :
    fromCoefficients (castCoefficients p [b, a, 0, 1]) =
      cubic (a : ZMod p) (b : ZMod p) := by
  simp only [castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty, Int.cast_zero, Int.cast_one, cubic]
  simp only [map_zero, map_one]
  ring

theorem cast_sourceTaggedOddStep_cubic (p : Nat) (a b : Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) :
    castTagged p (sourceTaggedOddStep p [b, a, 0, 1] psi m) =
      hostOddStep (a : ZMod p) (b : ZMod p)
        (fun index => castTagged p (psi index)) m :=
  cast_sourceTaggedOddStep_short p [b, a, 0, 1] a b psi m
    (shortCubic_coefficients p a b)

theorem cast_sourceTaggedEvenNumerator_cubic (p : Nat) (a b : Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) :
    (sourceTaggedEvenNumerator p [b, a, 0, 1] psi m).map (castTagged p) =
      tagEvenNumerator (cubic (a : ZMod p) (b : ZMod p))
        (fun index => castTagged p (psi index)) m :=
  cast_sourceTaggedEvenNumerator_short p [b, a, 0, 1] a b psi m
    (shortCubic_coefficients p a b)

theorem normalized_polynomial_is_scaled (p : Nat) (values : List Int)
    (inverseLead : Int) :
    fromCoefficients
        (castCoefficients p (normalizeIntegerCoefficients p values inverseLead)) =
      fromCoefficients (castCoefficients p values) * C (inverseLead : ZMod p) := by
  rw [cast_normalizeIntegerCoefficients, fromCoefficients_scale]

/-- The literal nonmonic factor calculation and full divisor row in both
hosts have the same polynomial effect as a monic-normalized row. -/
theorem nonmonicIntegerRow_refines_normalized (p : Nat)
    (values divisor : List Int) (start : Nat)
    (leadValue inverseLead : Int)
    (fits : start + divisor.length ≤ values.length) :
    fromCoefficients (castCoefficients p
      (subtractIntegerRow p values divisor start
        ((leadValue * inverseLead) % (p : Int)) fits)) =
      fromCoefficients (castCoefficients p
        (subtractIntegerRow p values
          (normalizeIntegerCoefficients p divisor inverseLead) start
          leadValue (by simpa [normalizeIntegerCoefficients] using fits))) := by
  rw [fromCoefficients_cast_subtractIntegerRow,
    fromCoefficients_cast_subtractIntegerRow,
    normalized_polynomial_is_scaled]
  rw [cast_mod]
  simp only [Int.cast_mul]
  rw [map_mul]
  ring

theorem normalized_modulus_isMonicOfDegree (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    IsMonicOfDegree (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)))
      initial.length := by
  classical
  let coefficients := castCoefficients p
    (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
  have length : coefficients.length = initial.length + 1 := by
    simp [coefficients, castCoefficients_length,
      normalizeIntegerCoefficients]
  have degreeBound : (fromCoefficients coefficients).natDegree ≤ initial.length := by
    apply (natDegree_le_iff_coeff_eq_zero).2
    intro position above
    exact fromCoefficients_coeff_outside coefficients position (by omega)
  have top : (fromCoefficients coefficients).coeff initial.length = 1 := by
    rw [fromCoefficients_coeff_in_range coefficients initial.length (by omega)]
    simp [coefficients, castCoefficients_append, castCoefficients_length,
      normalizeIntegerCoefficients]
    simpa [castCoefficients, cast_mod] using inverseLaw
  exact (isMonicOfDegree_iff _ _).2 ⟨degreeBound, top⟩

theorem normalized_modulus_is_monic (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead))).Monic :=
  (normalized_modulus_isMonicOfDegree p initial lead inverseLead inverseLaw).monic

theorem normalized_modulus_root_iff (p : Nat) [Fact (Nat.Prime p)]
    (values : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (x : ZMod p) :
    (fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p values inverseLead))).eval x = 0 ↔
      (fromCoefficients (castCoefficients p values)).eval x = 0 := by
  rw [normalized_polynomial_is_scaled, Polynomial.eval_mul, Polynomial.eval_C]
  have inverseNonzero : (inverseLead : ZMod p) ≠ 0 := by
    intro zeroInverse
    simp [zeroInverse] at inverseLaw
  simp [mul_eq_zero, inverseNonzero]

theorem normalized_arrayResult_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (canonicalArrayResult
      ((castCoefficients p
        (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)).take
          initial.length)
      (castCoefficients p input)) =
      fromCoefficients (castCoefficients p input) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)) := by
  let modulus := castCoefficients p
    (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
  have certified := normalized_modulus_isMonicOfDegree p initial lead inverseLead
    inverseLaw
  have length : modulus.length = initial.length + 1 := by
    simp [modulus, castCoefficients_length, normalizeIntegerCoefficients]
  have lowLength : (modulus.take initial.length).length =
      (fromCoefficients modulus).natDegree := by
    rw [certified.natDegree_eq]
    simp [length]
  have lowDenotation := fromCoefficients_take_eraseLead modulus initial.length
    length certified.natDegree_eq
  exact canonicalArrayResult_correct (fromCoefficients modulus)
    (modulus.take initial.length) (castCoefficients p input)
    certified.monic lowLength lowDenotation

theorem normalized_integerArrayResult_correct (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (integerArrayResult p
        ((normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead).take
          initial.length) input)) =
      fromCoefficients (castCoefficients p input) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)) := by
  let modulus := castCoefficients p
    (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)
  have certified := normalized_modulus_isMonicOfDegree p initial lead inverseLead
    inverseLaw
  have length : modulus.length = initial.length + 1 := by
    simp [modulus, castCoefficients_length, normalizeIntegerCoefficients]
  have lowLength : (modulus.take initial.length).length =
      (fromCoefficients modulus).natDegree := by
    rw [certified.natDegree_eq]
    simp [length]
  have lowDenotation := fromCoefficients_take_eraseLead modulus initial.length
    length certified.natDegree_eq
  rw [cast_integerArrayResult, castCoefficients_take]
  exact arrayResult_correct (fromCoefficients modulus)
    (modulus.take initial.length) (castCoefficients p input)
    certified.monic lowLength lowDenotation

theorem normalized_canonicalIntegerResult_correct (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (canonicalIntegerArrayResult p
        ((normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead).take
          initial.length)
        (reduceIntegerCoefficients p input))) =
      fromCoefficients (castCoefficients p input) %ₘ
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)) := by
  rw [canonicalIntegerArrayResult, fromCoefficients_cast_trimIntegerHighZeros]
  rw [normalized_integerArrayResult_correct p initial
    (reduceIntegerCoefficients p input) lead inverseLead inverseLaw]
  rw [cast_reduceIntegerCoefficients]

theorem normalized_integerDivisionSweep_correct (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let modulus := normalizeIntegerCoefficients p
      (initial ++ [lead]) inverseLead
    let psi := fromCoefficients (castCoefficients p modulus)
    let result := integerDivisionSweep p modulus initial.length
      (by simp [modulus, normalizeIntegerCoefficients])
      input.length input 0 (le_refl input.length)
    result.1 = fromCoefficients (castCoefficients p input) /ₘ psi ∧
      fromCoefficients (castCoefficients p result.2) =
        fromCoefficients (castCoefficients p input) %ₘ psi := by
  let modulus := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  let psi := fromCoefficients (castCoefficients p modulus)
  have length : modulus.length = initial.length + 1 := by
    simp [modulus, normalizeIntegerCoefficients]
  have certified : IsMonicOfDegree psi initial.length :=
    normalized_modulus_isMonicOfDegree p initial lead inverseLead inverseLaw
  have bridge := integerDivisionSweep_refines p modulus input initial.length
    input.length length 0 (le_refl input.length)
  have generic :
      let result := divisionSweep psi initial.length input.length
        (fromCoefficients (castCoefficients p input)) 0
      result.1 = fromCoefficients (castCoefficients p input) /ₘ psi ∧
        result.2 = fromCoefficients (castCoefficients p input) %ₘ psi := by
    simpa [certified.natDegree_eq, castCoefficients_length] using
      (divisionSweep_list psi (castCoefficients p input) certified.monic)
  exact ⟨bridge.1.trans generic.1, bridge.2.trans generic.2⟩

/-- Starting from the hosts' zero-filled quotient array, every quotient-cell
assignment denotes the exact monic quotient after the descending sweep. -/
theorem normalized_integerDivisionArraySweep_correct (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let modulus := normalizeIntegerCoefficients p
      (initial ++ [lead]) inverseLead
    let quotient := List.replicate (input.length - initial.length) (0 : Int)
    let result := integerDivisionArraySweep p modulus initial.length
      (by simp [modulus, normalizeIntegerCoefficients])
      input.length input quotient (le_refl input.length)
      (by simp [quotient])
      (by intro index within _; simp [quotient])
    let psi := fromCoefficients (castCoefficients p modulus)
    let value := fromCoefficients (castCoefficients p input)
    fromCoefficients (castCoefficients p result.1) = value /ₘ psi ∧
      fromCoefficients (castCoefficients p result.2) = value %ₘ psi := by
  let modulus := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  let quotient := List.replicate (input.length - initial.length) (0 : Int)
  have length : modulus.length = initial.length + 1 := by
    simp [modulus, normalizeIntegerCoefficients]
  have space : input.length - initial.length ≤ quotient.length := by
    simp [quotient]
  have unused : ∀ index (within : index < quotient.length),
      index < input.length - initial.length →
        quotient.get ⟨index, within⟩ = 0 := by
    intro index within _
    simp [quotient]
  have bridge := integerDivisionArraySweep_refines p modulus input quotient
    initial.length input.length length (le_refl input.length) space unused
  have empty : fromCoefficients (castCoefficients p quotient) = 0 := by
    exact fromCoefficients_cast_replicate_zero p _
  dsimp only at bridge
  rw [empty] at bridge
  have correct := normalized_integerDivisionSweep_correct p initial input
    lead inverseLead inverseLaw
  exact ⟨bridge.1.trans correct.1,
    (congrArg (fun values => fromCoefficients (castCoefficients p values))
      bridge.2).trans correct.2⟩

/-- Rescaling the monic sweep's quotient gives a division certificate for
the original divisor, whose leading coefficient need not be one. -/
theorem normalized_integerDivisionSweep_nonmonic_certificate (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let modulus := normalizeIntegerCoefficients p
      (initial ++ [lead]) inverseLead
    let result := integerDivisionSweep p modulus initial.length
      (by simp [modulus, normalizeIntegerCoefficients])
      input.length input 0 (le_refl input.length)
    let raw := fromCoefficients (castCoefficients p (initial ++ [lead]))
    let value := fromCoefficients (castCoefficients p input)
    let remainder := fromCoefficients (castCoefficients p result.2)
    remainder + raw * (result.1 * C (inverseLead : ZMod p)) = value ∧
      remainder.degree < raw.degree := by
  let modulus := normalizeIntegerCoefficients p
    (initial ++ [lead]) inverseLead
  let psi := fromCoefficients (castCoefficients p modulus)
  let raw := fromCoefficients (castCoefficients p (initial ++ [lead]))
  let value := fromCoefficients (castCoefficients p input)
  have length : modulus.length = initial.length + 1 := by
    simp [modulus, normalizeIntegerCoefficients]
  let result := integerDivisionSweep p modulus initial.length length
    input.length input 0 (le_refl input.length)
  let remainder := fromCoefficients (castCoefficients p result.2)
  have bridge := integerDivisionSweep_refines p modulus input initial.length
    input.length length 0 (le_refl input.length)
  have invariant := divisionSweep_invariant psi initial.length input.length value 0
  have scaled : psi = raw * C (inverseLead : ZMod p) := by
    exact normalized_polynomial_is_scaled p (initial ++ [lead]) inverseLead
  dsimp only at bridge invariant
  simp only [add_zero, mul_zero] at invariant
  change result.1 = (divisionSweep psi initial.length input.length value 0).1 ∧
    remainder = (divisionSweep psi initial.length input.length value 0).2 at bridge
  have decomposition : remainder + psi * result.1 = value := by
    rw [bridge.2, bridge.1]
    exact invariant
  change remainder + raw * (result.1 * C (inverseLead : ZMod p)) = value ∧
    remainder.degree < raw.degree
  constructor
  · calc
      remainder + raw * (result.1 * C (inverseLead : ZMod p)) =
          remainder + psi * result.1 := by rw [scaled]; ring
      _ = value := decomposition
  · have correct := normalized_integerDivisionSweep_correct p initial input
        lead inverseLead inverseLaw
    change result.1 = value /ₘ psi ∧ remainder = value %ₘ psi at correct
    have monic := normalized_modulus_is_monic p initial lead inverseLead
      inverseLaw
    have inverseNonzero : (inverseLead : ZMod p) ≠ 0 := by
      intro zeroInverse
      simp [zeroInverse] at inverseLaw
    have bounded : remainder.degree < psi.degree := by
      rw [correct.2]
      exact degree_modByMonic_lt value monic
    rw [scaled, degree_mul_C inverseNonzero] at bounded
    exact bounded

/-- If the source recurrence inputs denote the classical division polynomials,
its even numerator is exactly divisible by the short-curve cubic. -/
theorem source_even_numerator_exact_division (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (psi : ℤ → Tagged (List Int)) (m : ℤ) (numerator : List Int)
    (inputs : ∀ n, castTagged p (psi n) =
      classicalTagged (a : ZMod p) (b : ZMod p) n)
    (source : sourceTaggedEvenNumerator p [b, a, 0, 1] psi m =
      some ⟨numerator, false⟩) :
    let f := cubic (a : ZMod p) (b : ZMod p)
    fromCoefficients (castCoefficients p numerator) %ₘ f = 0 ∧
      fromCoefficients (castCoefficients p numerator) /ₘ f =
        4 * (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m) := by
  have mapped := cast_sourceTaggedEvenNumerator_cubic p a b psi m
  rw [source] at mapped
  rw [show (fun index => castTagged p (psi index)) =
      classicalTagged (a : ZMod p) (b : ZMod p) from funext inputs] at mapped
  rw [classicalTagged_even_numerator] at mapped
  simp only [Option.map_some, castTagged, Option.some.injEq,
    Tagged.mk.injEq] at mapped
  have numerator_eq : fromCoefficients (castCoefficients p numerator) =
      4 * cubic (a : ZMod p) (b : ZMod p) *
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m) := by
    exact mapped.1
  rw [numerator_eq]
  exact classicalTagged_even_division (a : ZMod p) (b : ZMod p) m

/-- Initial `% p` normalization, source-sized zero quotient, dynamic division,
and the hosts' final quotient normalization. -/
noncomputable def sourceDivisionResult (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    List Int × List Int :=
  let values := trimIntegerHighZeros (reduceIntegerCoefficients p input)
  let quotient := List.replicate (values.length - initial.length) (0 : Int)
  let result := integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient (by simp [quotient])
    (by intro index within _; simp [quotient])
  (trimIntegerHighZeros (reduceIntegerCoefficients p result.1), result.2)

theorem sourceDivisionResult_certificate (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let result := sourceDivisionResult p initial input lead inverseLead inverseLaw
    let raw := fromCoefficients (castCoefficients p (initial ++ [lead]))
    fromCoefficients (castCoefficients p result.2) +
        raw * fromCoefficients (castCoefficients p result.1) =
      fromCoefficients (castCoefficients p input) ∧
      result.2.length < (initial ++ [lead]).length := by
  let values := trimIntegerHighZeros (reduceIntegerCoefficients p input)
  let quotient := List.replicate (values.length - initial.length) (0 : Int)
  have space : values.length - initial.length ≤ quotient.length := by
    simp [quotient]
  have unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0 := by
    intro index within _
    simp [quotient]
  let execution := integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused
  have reconstructed := integerDynamicDivision_reconstructs p initial lead
    inverseLead inverseLaw values quotient space unused
  have short := integerDynamicDivision_remainder_short p initial lead
    inverseLead inverseLaw values quotient space unused
  have normalizedInput : fromCoefficients (castCoefficients p values) =
      fromCoefficients (castCoefficients p input) := by
    rw [fromCoefficients_cast_trimIntegerHighZeros,
      cast_reduceIntegerCoefficients]
  have emptyQuotient : fromCoefficients (castCoefficients p quotient) = 0 :=
    fromCoefficients_cast_replicate_zero p _
  change (fromCoefficients (castCoefficients p execution.2) +
      fromCoefficients (castCoefficients p (initial ++ [lead])) *
        fromCoefficients (castCoefficients p
          (trimIntegerHighZeros (reduceIntegerCoefficients p execution.1))) =
        fromCoefficients (castCoefficients p input)) ∧
      execution.2.length < (initial ++ [lead]).length
  rw [fromCoefficients_cast_trimIntegerHighZeros,
    cast_reduceIntegerCoefficients]
  exact ⟨by simpa [normalizedInput, emptyQuotient] using reconstructed, short⟩

/-- The exact success check of the hosts' extended-Euclid inverse routine:
    divide `value * inverse` by the modulus, require remainder `[1]`, and
    reconstruct the product. The source-shaped division proof turns those
    checks into a polynomial Bézout identity. -/
theorem sourceDivisionResult_inverse_certificate (p : Nat)
    [Fact (Nat.Prime p)]
    (initial value inverse : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p value inverse)
        lead inverseLead inverseLaw).2 = [1]) :
    fromCoefficients (castCoefficients p value) *
        fromCoefficients (castCoefficients p inverse) =
      fromCoefficients (castCoefficients p (initial ++ [lead])) *
        fromCoefficients (castCoefficients p
          (sourceDivisionResult p initial
            (multiplyIntegerLoops p value inverse)
            lead inverseLead inverseLaw).1) + 1 := by
  have certificate := (sourceDivisionResult_certificate p initial
    (multiplyIntegerLoops p value inverse) lead inverseLead inverseLaw).1
  rw [remainderOne] at certificate
  have oneMeaning : fromCoefficients (castCoefficients p ([1] : List Int)) =
      (1 : Polynomial (ZMod p)) := by
    simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  rw [oneMeaning, multiplyIntegerLoops_correct] at certificate
  linear_combination -certificate

theorem sourceDivisionResult_canonical (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let result := sourceDivisionResult p initial input lead inverseLead inverseLaw
    trimIntegerHighZeros result.1 = result.1 ∧
      trimIntegerHighZeros result.2 = result.2 := by
  let values := trimIntegerHighZeros (reduceIntegerCoefficients p input)
  let quotient := List.replicate (values.length - initial.length) (0 : Int)
  have space : values.length - initial.length ≤ quotient.length := by
    simp [quotient]
  have unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0 := by
    intro index within _
    simp [quotient]
  let execution := integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused
  change trimIntegerHighZeros
      (trimIntegerHighZeros (reduceIntegerCoefficients p execution.1)) =
        trimIntegerHighZeros (reduceIntegerCoefficients p execution.1) ∧
      trimIntegerHighZeros execution.2 = execution.2
  exact ⟨trimIntegerHighZeros_idempotent _,
    integerDynamicDivision_remainder_trimmed p initial lead inverseLead
      inverseLaw values quotient space unused
      (trimIntegerHighZeros_idempotent _)⟩

theorem sourceDivisionResult_exact (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    let result := sourceDivisionResult p initial input lead inverseLead inverseLaw
    let psi := fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead))
    let value := fromCoefficients (castCoefficients p input)
    fromCoefficients (castCoefficients p result.2) = value %ₘ psi ∧
      fromCoefficients (castCoefficients p result.1) *
        C (lead : ZMod p) = value /ₘ psi := by
  let result := sourceDivisionResult p initial input lead inverseLead inverseLaw
  let raw := fromCoefficients (castCoefficients p (initial ++ [lead]))
  let psi := fromCoefficients (castCoefficients p
    (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead))
  let value := fromCoefficients (castCoefficients p input)
  let remainder := fromCoefficients (castCoefficients p result.2)
  let quotient := fromCoefficients (castCoefficients p result.1)
  have certificate := sourceDivisionResult_certificate p initial input lead
    inverseLead inverseLaw
  have certified := normalized_modulus_isMonicOfDegree p initial lead
    inverseLead inverseLaw
  have scaled : psi = raw * C (inverseLead : ZMod p) :=
    normalized_polynomial_is_scaled p (initial ++ [lead]) inverseLead
  have scaleInverse : C (inverseLead : ZMod p) * C (lead : ZMod p) = 1 := by
    rw [← map_mul, _root_.mul_comm (inverseLead : ZMod p)
      (lead : ZMod p), inverseLaw]
    simp
  have decomposition : remainder + psi * (quotient * C (lead : ZMod p)) =
      value := by
    rw [scaled]
    calc
      remainder + (raw * C (inverseLead : ZMod p)) *
          (quotient * C (lead : ZMod p)) =
        remainder + raw * quotient *
          (C (inverseLead : ZMod p) * C (lead : ZMod p)) := by ring
      _ = remainder + raw * quotient := by rw [scaleInverse]; ring
      _ = value := certificate.1
  have shortDegree : remainder.degree < psi.degree := by
    rw [degree_eq_natDegree certified.monic.ne_zero, certified.natDegree_eq]
    apply (degree_lt_iff_coeff_zero remainder initial.length).2
    intro index above
    have bound := certificate.2
    change result.2.length < (initial ++ [lead]).length at bound
    simp only [List.length_append, List.length_singleton] at bound
    exact fromCoefficients_coeff_outside (castCoefficients p result.2)
      index (by rw [castCoefficients_length]; omega)
  have unique := div_modByMonic_unique (quotient * C (lead : ZMod p))
    remainder certified.monic ⟨decomposition, shortDegree⟩
  exact ⟨unique.2.symm, unique.1.symm⟩

/-- The hosts divide by the raw, possibly nonmonic right operand. Their
    explicit inverse of its leading cell yields Mathlib's ordinary field
    polynomial remainder, not merely a congruent polynomial. This is the
    Euclid-loop transition needed by both source gcd routines. -/
theorem sourceDivisionResult_polynomial_mod (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    fromCoefficients (castCoefficients p
      (sourceDivisionResult p initial input lead inverseLead inverseLaw).2) =
      fromCoefficients (castCoefficients p input) %
        fromCoefficients (castCoefficients p (initial ++ [lead])) := by
  let raw := fromCoefficients (castCoefficients p (initial ++ [lead]))
  have top : raw.coeff initial.length = (lead : ZMod p) := by
    dsimp [raw]
    rw [fromCoefficients_coeff_in_range _ _ (by
      simp [castCoefficients_length])]
    simp [castCoefficients_append, castCoefficients_length,
      castCoefficients]
  have degreeBound : raw.natDegree ≤ initial.length := by
    apply (natDegree_le_iff_coeff_eq_zero).2
    intro position above
    exact fromCoefficients_coeff_outside
      (castCoefficients p (initial ++ [lead])) position
      (by simp [castCoefficients_length]; omega)
  have topNonzero : (lead : ZMod p) ≠ 0 := by
    intro zero
    simp [zero] at inverseLaw
  have degreeLower : initial.length ≤ raw.natDegree :=
    Polynomial.le_natDegree_of_ne_zero (top ▸ topNonzero)
  have degreeEq : raw.natDegree = initial.length := by omega
  have rawLeading : raw.leadingCoeff = (lead : ZMod p) := by
    rw [Polynomial.leadingCoeff, degreeEq]
    exact top
  have inverseEq : (lead : ZMod p)⁻¹ = (inverseLead : ZMod p) :=
    ZMod.inv_eq_of_mul_eq_one p _ _ inverseLaw
  have exact := (sourceDivisionResult_exact p initial input
    lead inverseLead inverseLaw).1
  rw [Polynomial.mod_def, rawLeading, inverseEq]
  simpa only [normalized_polynomial_is_scaled] using exact

/-- One concrete source division preserves the Euclidean gcd invariant.
    The argument order matches the hosts' `(left,right) → (right,remainder)`
    update, with `right` first in the mathematical invariant. -/
theorem sourceDivisionResult_gcd_step (p : Nat)
    [Fact (Nat.Prime p)] (left initial : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p (initial ++ [lead])))
      (fromCoefficients (castCoefficients p left)) =
    EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p
        (sourceDivisionResult p initial left lead inverseLead inverseLaw).2))
      (fromCoefficients (castCoefficients p (initial ++ [lead]))) := by
  rw [EuclideanDomain.gcd_val]
  rw [sourceDivisionResult_polynomial_mod p initial left lead inverseLead
    inverseLaw]

/-- A finite host-shaped Euclidean trace records each actual remainder
    returned by the proved integer-list divider. The inverse-law parameter
    records the manual leading-cell inverse used by each source call. -/
inductive SourceGcdTrace (p : Nat) [Fact (Nat.Prime p)] :
    List Int → List Int → List Int → Prop where
  | done (left : List Int) : SourceGcdTrace p left [] left
  | step (left initial : List Int) (lead inverseLead : Int)
      (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
      (final : List Int)
      (next : SourceGcdTrace p (initial ++ [lead])
        (sourceDivisionResult p initial left lead inverseLead inverseLaw).2
        final) :
      SourceGcdTrace p left (initial ++ [lead]) final

/-- Every finite source-shaped Euclid trace ends at the exact polynomial
    gcd. This covers nonmonic divisors and every intermediate source array. -/
theorem SourceGcdTrace.gcd_correct (p : Nat)
    [Fact (Nat.Prime p)] {left right final : List Int}
    (trace : SourceGcdTrace p left right final) :
    EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p right))
      (fromCoefficients (castCoefficients p left)) =
    fromCoefficients (castCoefficients p final) := by
  induction trace with
  | done left =>
      simp [castCoefficients, fromCoefficients_empty,
        EuclideanDomain.gcd_zero_left]
  | step left initial lead inverseLead inverseLaw final next ih =>
      rw [sourceDivisionResult_gcd_step p left initial lead inverseLead
        inverseLaw]
      exact ih

theorem normalizeFieldArray_polynomial (p : Nat) (values : List Int) :
    fromCoefficients (castCoefficients p (normalizeFieldArray p values)) =
      fromCoefficients (castCoefficients p values) := by
  rw [normalizeFieldArray, fromCoefficients_cast_trimIntegerHighZeros,
    cast_reduceIntegerCoefficients]

/-- The canonical reduced-and-trimmed source array is empty exactly when
    its polynomial is zero over the prime field. -/
theorem normalizeFieldArray_eq_nil_iff_polynomial_zero (p : Nat)
    [Fact (Nat.Prime p)] (values : List Int) :
    normalizeFieldArray p values = [] ↔
      fromCoefficients (castCoefficients p values) = 0 := by
  constructor
  · intro empty
    rw [← normalizeFieldArray_polynomial p values, empty]
    rfl
  · intro zero
    by_contra nonempty
    let normalized := normalizeFieldArray p values
    have topNonzero := normalizeFieldArray_lead_nonzero p values nonempty
    have lengthPositive : 0 < normalized.length :=
      List.length_pos_of_ne_nil nonempty
    have within : normalized.length - 1 <
        (castCoefficients p normalized).length := by
      rw [castCoefficients_length]
      omega
    have coefficientNonzero :
        (fromCoefficients (castCoefficients p normalized)).coeff
          (normalized.length - 1) ≠ 0 := by
      have castTop : (castCoefficients p normalized).getLast
          (List.ne_nil_of_length_pos (by
            simpa [castCoefficients_length] using lengthPositive)) ≠ 0 := by
        rw [castCoefficients_getLast]
        exact topNonzero
      rw [fromCoefficients_coeff_in_range _ _ within]
      simpa [List.getLast_eq_getElem, castCoefficients_length] using castTop
    have normalizedZero :
        fromCoefficients (castCoefficients p normalized) = 0 := by
      rw [normalizeFieldArray_polynomial]
      exact zero
    rw [normalizedZero] at coefficientNonzero
    exact coefficientNonzero (by simp)

theorem trimIntegerHighZeros_mem (values : List Int) (value : Int)
    (member : value ∈ trimIntegerHighZeros values) : value ∈ values := by
  induction values with
  | nil => simp [trimIntegerHighZeros] at member
  | cons head rest ih =>
    simp only [trimIntegerHighZeros] at member
    split_ifs at member with removed
    · simp at member
    · rcases List.mem_cons.mp member with equal | inRest
      · exact List.mem_cons.mpr (Or.inl equal)
      · exact List.mem_cons.mpr (Or.inr (ih inRest))

theorem trimIntegerHighZeros_preserves_reduced (p : Nat)
    (values : List Int)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    ∀ value ∈ trimIntegerHighZeros values,
      value % (p : Int) = value := by
  intro value member
  exact reduced value (trimIntegerHighZeros_mem values value member)

theorem reduceIntegerCoefficients_reduced (p : Nat)
    (values : List Int) :
    ∀ value ∈ reduceIntegerCoefficients p values,
      value % (p : Int) = value := by
  intro value member
  obtain ⟨original, _, equal⟩ := List.mem_map.mp member
  subst value
  simp

private theorem reduceIntegerCoefficients_of_reduced (p : Nat)
    (values : List Int)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    reduceIntegerCoefficients p values = values := by
  induction values with
  | nil => rfl
  | cons head tail ih =>
      have headReduced := reduced head (by simp)
      have tailReduced : ∀ value ∈ tail, value % (p : Int) = value := by
        intro value member
        exact reduced value (by simp [member])
      change head % (p : Int) :: reduceIntegerCoefficients p tail =
        head :: tail
      rw [headReduced, ih tailReduced]

theorem subtractIntegerRow_preserves_reduced (p : Nat)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    ∀ value ∈ subtractIntegerRow p values coefficients start lead fits,
      value % (p : Int) = value := by
  apply (List.forall_mem_iff_getElem
    (l := subtractIntegerRow p values coefficients start lead fits)
    (p := fun value : Int => value % (p : Int) = value)).2
  intro index within
  have oldWithin : index < values.length := by
    rw [subtractIntegerRow_length] at within
    exact within
  by_cases inside : start ≤ index ∧ index < start + coefficients.length
  · let offset := index - start
    have offsetWithin : offset < coefficients.length := by omega
    have indexEq : index = start + offset := by omega
    have updated := subtractIntegerRow_get_inside p values coefficients
      start lead fits offset offsetWithin
    have current :
        (subtractIntegerRow p values coefficients start lead fits)[index] =
          (values.get ⟨start + offset, by omega⟩ -
            lead * coefficients.get ⟨offset, offsetWithin⟩) % (p : Int) := by
      simpa only [indexEq, List.get_eq_getElem] using updated
    rw [current]
    simp
  · have outside : index < start ∨
        start + coefficients.length ≤ index := by omega
    have unchanged := subtractIntegerRow_get_outside p values coefficients
      start lead fits index oldWithin outside
    have current :
        (subtractIntegerRow p values coefficients start lead fits)[index] =
          values[index] := by
      simpa only [List.get_eq_getElem] using unchanged
    rw [current]
    exact reduced _ (List.getElem_mem oldWithin)

theorem integerDynamicDivision_remainder_reduced (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (values quotient : List Int)
    (space : values.length - initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0)
    (allReduced : ∀ value ∈ values, value % (p : Int) = value) :
    let result := integerDynamicDivision p initial lead inverseLead inverseLaw
      values quotient space unused
    ∀ value ∈ result.2, value % (p : Int) = value := by
  fun_induction integerDynamicDivision p initial lead inverseLead inverseLaw
    values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd
      top topRange factor updated reduced shorter quotientRange nextQuotient
      nextSpace nextUnused _ _ ih =>
      have updatedReduced : ∀ value ∈ updated,
          value % (p : Int) = value := by
        exact subtractIntegerRow_preserves_reduced p sourceValues
          (initial ++ [lead]) offset factor atEnd.le allReduced
      exact ih (trimIntegerHighZeros_preserves_reduced p updated updatedReduced)
  | case2 => exact allReduced

theorem sourceDivisionResult_remainder_reduced (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    ∀ value ∈ (sourceDivisionResult p initial input lead inverseLead
      inverseLaw).2, value % (p : Int) = value := by
  let values := trimIntegerHighZeros (reduceIntegerCoefficients p input)
  let quotient := List.replicate (values.length - initial.length) (0 : Int)
  have space : values.length - initial.length ≤ quotient.length := by
    simp [quotient]
  have unused : ∀ index (within : index < quotient.length),
      index < values.length - initial.length →
        quotient.get ⟨index, within⟩ = 0 := by
    intro index within _
    simp [quotient]
  have valuesReduced : ∀ value ∈ values,
      value % (p : Int) = value :=
    trimIntegerHighZeros_preserves_reduced p _
      (reduceIntegerCoefficients_reduced p input)
  exact integerDynamicDivision_remainder_reduced p initial lead inverseLead
    inverseLaw values quotient space unused valuesReduced

theorem sourceDivisionResult_remainder_canonical (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    normalizeFieldArray p
      (sourceDivisionResult p initial input lead inverseLead inverseLaw).2 =
        (sourceDivisionResult p initial input lead inverseLead inverseLaw).2 := by
  let remainder :=
    (sourceDivisionResult p initial input lead inverseLead inverseLaw).2
  have reduced := sourceDivisionResult_remainder_reduced p initial input
    lead inverseLead inverseLaw
  have trimmed := (sourceDivisionResult_canonical p initial input lead
    inverseLead inverseLaw).2
  change normalizeFieldArray p remainder = remainder
  rw [normalizeFieldArray,
    reduceIntegerCoefficients_of_reduced p remainder reduced]
  exact trimmed

theorem normalizeFieldArray_mem_reduced (p : Nat) (values : List Int)
    (value : Int) (member : value ∈ normalizeFieldArray p values) :
    value % (p : Int) = value := by
  have reducedMember := trimIntegerHighZeros_mem
    (reduceIntegerCoefficients p values) value member
  obtain ⟨original, _, equal⟩ := List.mem_map.mp reducedMember
  subst value
  simp

theorem normalizeFieldArray_idempotent (p : Nat) (values : List Int) :
    normalizeFieldArray p (normalizeFieldArray p values) =
      normalizeFieldArray p values := by
  unfold normalizeFieldArray
  rw [reduceIntegerCoefficients_of_reduced p
    (trimIntegerHighZeros (reduceIntegerCoefficients p values))]
  · exact trimIntegerHighZeros_idempotent _
  · intro value member
    exact normalizeFieldArray_mem_reduced p values value member

theorem normalizeFieldArray_multiplyIntegerLoops (p : Nat)
    (left right : List Int) :
    normalizeFieldArray p (multiplyIntegerLoops p left right) =
      multiplyIntegerLoops p left right := by
  cases left with
  | nil => rfl
  | cons first rest =>
    cases right with
    | nil => rfl
    | cons second others =>
      change normalizeFieldArray p (normalizeFieldArray p _) =
        normalizeFieldArray p _
      exact normalizeFieldArray_idempotent p _

theorem normalizeFieldArray_natDegree (p : Nat)
    [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : normalizeFieldArray p values ≠ []) :
    (fromCoefficients
      (castCoefficients p (normalizeFieldArray p values))).natDegree =
      (normalizeFieldArray p values).length - 1 := by
  let normalized := normalizeFieldArray p values
  have lengthPositive : 0 < normalized.length :=
    List.length_pos_of_ne_nil nonempty
  have castTop : (castCoefficients p normalized).getLast
      (List.ne_nil_of_length_pos (by
        simpa [castCoefficients_length] using lengthPositive)) ≠ 0 := by
    rw [castCoefficients_getLast]
    exact normalizeFieldArray_lead_nonzero p values nonempty
  have within : normalized.length - 1 <
      (castCoefficients p normalized).length := by
    rw [castCoefficients_length]
    omega
  have coefficientNonzero :
      (fromCoefficients (castCoefficients p normalized)).coeff
        (normalized.length - 1) ≠ 0 := by
    rw [fromCoefficients_coeff_in_range _ _ within]
    simpa [List.getLast_eq_getElem, castCoefficients_length] using castTop
  have lower := Polynomial.le_natDegree_of_ne_zero coefficientNonzero
  have upper := fromCoefficients_natDegree_lt_length
    (castCoefficients p normalized)
  rw [castCoefficients_length] at upper
  change (fromCoefficients (castCoefficients p normalized)).natDegree =
    normalized.length - 1
  omega

/-- Canonical low-first arrays use the literal singleton `[1]` exactly for
    the constant-one polynomial. This validates the hosts' list equality
    test after normalization. -/
theorem normalizeFieldArray_eq_one_iff_polynomial_one (p : Nat)
    [Fact (Nat.Prime p)] (values : List Int) :
    normalizeFieldArray p values = [1] ↔
      fromCoefficients (castCoefficients p values) = 1 := by
  constructor
  · intro one
    rw [← normalizeFieldArray_polynomial p values, one]
    simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  · intro polynomialOne
    have nonempty : normalizeFieldArray p values ≠ [] := by
      intro empty
      have polynomialZero :=
        (normalizeFieldArray_eq_nil_iff_polynomial_zero p values).1 empty
      rw [polynomialOne] at polynomialZero
      exact one_ne_zero polynomialZero
    have degree := normalizeFieldArray_natDegree p values nonempty
    rw [normalizeFieldArray_polynomial p values, polynomialOne] at degree
    have lengthOne : (normalizeFieldArray p values).length = 1 := by
      have positive := List.length_pos_of_ne_nil nonempty
      simp only [Polynomial.natDegree_one] at degree
      omega
    cases array : normalizeFieldArray p values with
    | nil => exact False.elim (nonempty array)
    | cons head tail =>
      cases tail with
      | nil =>
        have headCast : (head : ZMod p) = 1 := by
          have represented :
              fromCoefficients (castCoefficients p [head]) =
                (1 : Polynomial (ZMod p)) := by
            rw [← array, normalizeFieldArray_polynomial]
            exact polynomialOne
          have coefficient := congrArg (·.coeff 0) represented
          simpa [castCoefficients, fromCoefficients_cons,
            fromCoefficients_empty] using coefficient
        have headReduced : head % (p : Int) = head :=
          normalizeFieldArray_mem_reduced p values head (by simp [array])
        have congruent : head % (p : Int) = (1 : Int) % (p : Int) :=
          (ZMod.intCast_eq_intCast_iff' head 1 p).1
            (by simpa using headCast)
        have oneMod : (1 : Int) % (p : Int) = 1 := by
          have prime : Nat.Prime p := Fact.out
          exact Int.emod_eq_of_lt (by omega) (by exact_mod_cast prime.one_lt)
        have headOne : head = 1 := by
          simpa [headReduced, oneMod] using congruent
        simp [headOne]
      | cons next rest =>
        simp [array] at lengthOne

/-- Both hosts make a nonzero final gcd monic by multiplying with the
    manually inverted leading coefficient. This is exactly the polynomial
    represented by that final returned integer array. -/
theorem SourceGcdTrace.monic_result (p : Nat)
    [Fact (Nat.Prime p)] {left right : List Int}
    (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (trace : SourceGcdTrace p left right (initial ++ [lead])) :
    (fromCoefficients (castCoefficients p
      (multiplyIntegerLoops p (initial ++ [lead]) [inverseLead]))).Monic ∧
    fromCoefficients (castCoefficients p
      (multiplyIntegerLoops p (initial ++ [lead]) [inverseLead])) =
      EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p right))
        (fromCoefficients (castCoefficients p left)) *
        C (inverseLead : ZMod p) := by
  have normalizedEq :
      fromCoefficients (castCoefficients p
        (multiplyIntegerLoops p (initial ++ [lead]) [inverseLead])) =
      fromCoefficients (castCoefficients p
        (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead)) := by
    rw [multiplyIntegerLoops_correct,
      normalized_polynomial_is_scaled]
    simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  have monic := (normalized_modulus_isMonicOfDegree p initial lead
    inverseLead inverseLaw).monic
  constructor
  · rw [normalizedEq]
    exact monic
  · rw [multiplyIntegerLoops_correct]
    simpa [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty] using congrArg
        (· * C (inverseLead : ZMod p)) (trace.gcd_correct p).symm

/-- A total Euclid loop over integer coefficient arrays. Each divisor is
    first reduced modulo `p` and trimmed, so a nonempty leading cell has a
    proved manual inverse. The source divider strictly shortens the next
    divisor. -/
noncomputable def sourceGcdNormalized (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int) : List Int := by
  let divisor := normalizeFieldArray p right
  by_cases empty : divisor = []
  · exact left
  · let lead := divisor.getLast empty
    let initial := divisor.dropLast
    have decomposition : initial ++ [lead] = divisor :=
      List.dropLast_append_getLast empty
    have nonzero : (lead : ZMod p) ≠ 0 :=
      normalizeFieldArray_lead_nonzero p right empty
    let witness := manualInverseInt_correct p lead nonzero
    let inverse := witness.choose
    have inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1 :=
      witness.choose_spec.2
    let remainder :=
      (sourceDivisionResult p initial left lead inverse inverseLaw).2
    have shorter : remainder.length < right.length := by
      have bound := (sourceDivisionResult_certificate p initial left lead
        inverse inverseLaw).2
      rw [decomposition] at bound
      exact lt_of_lt_of_le bound (normalizeFieldArray_length_le p right)
    exact sourceGcdNormalized p divisor remainder
termination_by right.length
decreasing_by exact shorter

theorem sourceGcdNormalized_correct (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int) :
    EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p right))
      (fromCoefficients (castCoefficients p left)) =
    fromCoefficients (castCoefficients p
      (sourceGcdNormalized p left right)) := by
  fun_induction sourceGcdNormalized p left right with
  | case1 left right divisor empty =>
      have rightZero :
          fromCoefficients (castCoefficients p right) = 0 := by
        have normalizedEmpty : normalizeFieldArray p right = [] := empty
        rw [← normalizeFieldArray_polynomial p right, normalizedEmpty]
        rfl
      rw [rightZero, EuclideanDomain.gcd_zero_left]
  | case2 left right divisor nonempty lead initial decomposition nonzero
      witness inverse inverseLaw remainder shorter ih1 =>
      calc
        EuclideanDomain.gcd
            (fromCoefficients (castCoefficients p right))
            (fromCoefficients (castCoefficients p left)) =
          EuclideanDomain.gcd
            (fromCoefficients (castCoefficients p divisor))
            (fromCoefficients (castCoefficients p left)) := by
              rw [normalizeFieldArray_polynomial p right]
        _ = EuclideanDomain.gcd
              (fromCoefficients (castCoefficients p remainder))
              (fromCoefficients (castCoefficients p divisor)) := by
              rw [← decomposition]
              exact sourceDivisionResult_gcd_step p left initial lead inverse
                inverseLaw
        _ = fromCoefficients (castCoefficients p
              (sourceGcdNormalized p divisor remainder)) := ih1

/-- On the canonical arrays produced by the host divider, the total gcd
    model takes the exact `(left,right) → (right,remainder)` loop step. -/
theorem sourceGcdNormalized_canonical_step (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int)
    (canonical : normalizeFieldArray p right = right)
    (nonempty : right ≠ []) :
    let initial := right.dropLast
    let lead := right.getLast nonempty
    ∃ inverse : Int, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1,
        sourceGcdNormalized p left right =
          sourceGcdNormalized p right
            (sourceDivisionResult p initial left lead inverse inverseLaw).2 := by
  let initial := right.dropLast
  let lead := right.getLast nonempty
  have normalizedNonempty : normalizeFieldArray p right ≠ [] := by
    rw [canonical]
    exact nonempty
  have leadNonzero : (lead : ZMod p) ≠ 0 := by
    have h := normalizeFieldArray_lead_nonzero p right normalizedNonempty
    simp only [canonical] at h
    exact h
  let witness := manualInverseInt_correct p lead leadNonzero
  let inverse := witness.choose
  have inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1 :=
    witness.choose_spec.2
  refine ⟨inverse, witness.choose_spec.1, inverseLaw, ?_⟩
  conv_lhs => rw [sourceGcdNormalized]
  simp only [canonical, dite_eq_right nonempty]
  rfl

theorem sourceGcdNormalized_empty (p : Nat)
    [Fact (Nat.Prime p)] (left : List Int) :
    sourceGcdNormalized p left [] = left := by
  unfold sourceGcdNormalized
  simp [normalizeFieldArray, reduceIntegerCoefficients,
    trimIntegerHighZeros]

/-- The exact loop step also preserves the canonical-divisor invariant,
    allowing the next host `while` iteration to use the same equation. -/
theorem sourceGcdNormalized_canonical_step_invariant (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int)
    (canonical : normalizeFieldArray p right = right)
    (nonempty : right ≠ []) :
    let initial := right.dropLast
    let lead := right.getLast nonempty
    ∃ inverse : Int, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1,
        let remainder :=
          (sourceDivisionResult p initial left lead inverse inverseLaw).2
        sourceGcdNormalized p left right =
            sourceGcdNormalized p right remainder ∧
          normalizeFieldArray p remainder = remainder := by
  obtain ⟨inverse, found, inverseLaw, step⟩ :=
    sourceGcdNormalized_canonical_step p left right canonical nonempty
  exact ⟨inverse, found, inverseLaw, step,
    sourceDivisionResult_remainder_canonical p right.dropLast left
      (right.getLast nonempty) inverse inverseLaw⟩

/-- Final source-style monic normalization of the total integer-array
    Euclid result. The zero gcd stays empty. -/
noncomputable def sourceMonicGcd (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) : List Int := by
  let result := normalizeFieldArray p (sourceGcdNormalized p left right)
  by_cases empty : result = []
  · exact []
  · let lead := result.getLast empty
    have nonzero : (lead : ZMod p) ≠ 0 :=
      normalizeFieldArray_lead_nonzero p
        (sourceGcdNormalized p left right) empty
    let witness := manualInverseInt_correct p lead nonzero
    exact multiplyIntegerLoops p result [witness.choose]

theorem sourceMonicGcd_canonical (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) :
    normalizeFieldArray p (sourceMonicGcd p left right) =
      sourceMonicGcd p left right := by
  unfold sourceMonicGcd
  dsimp only
  split_ifs
  · rfl
  · exact normalizeFieldArray_multiplyIntegerLoops p _ _

/-- The total source-shaped gcd returns either zero or the monic associate
    of the mathematical gcd. -/
theorem sourceMonicGcd_spec (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) :
    let g := EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p right))
      (fromCoefficients (castCoefficients p left))
    let output := fromCoefficients
      (castCoefficients p (sourceMonicGcd p left right))
    (output = 0 ∧ g = 0) ∨
      (output.Monic ∧ ∃ scalar : ZMod p,
        scalar ≠ 0 ∧ output = g * C scalar) := by
  unfold sourceMonicGcd
  dsimp only
  split_ifs with empty
  · left
    constructor
    · rfl
    · calc
        EuclideanDomain.gcd
            (fromCoefficients (castCoefficients p right))
            (fromCoefficients (castCoefficients p left)) =
          fromCoefficients (castCoefficients p
            (sourceGcdNormalized p left right)) :=
              sourceGcdNormalized_correct p left right
        _ = fromCoefficients (castCoefficients p
              (normalizeFieldArray p (sourceGcdNormalized p left right))) :=
              (normalizeFieldArray_polynomial p _).symm
        _ = 0 := by rw [empty]; rfl
  · let result := normalizeFieldArray p (sourceGcdNormalized p left right)
    let lead := result.getLast empty
    have nonzero : (lead : ZMod p) ≠ 0 :=
      normalizeFieldArray_lead_nonzero p
        (sourceGcdNormalized p left right) empty
    let witness := manualInverseInt_correct p lead nonzero
    let inverse := witness.choose
    have inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1 :=
      witness.choose_spec.2
    have decomposition : result.dropLast ++ [lead] = result :=
      List.dropLast_append_getLast empty
    have normalizedEq :
        fromCoefficients (castCoefficients p
          (multiplyIntegerLoops p result [inverse])) =
        fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p result inverse)) := by
      rw [multiplyIntegerLoops_correct,
        normalized_polynomial_is_scaled]
      simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
    have resultMonic :
        (fromCoefficients (castCoefficients p
          (multiplyIntegerLoops p result [inverse]))).Monic := by
      rw [normalizedEq]
      have monic := (normalized_modulus_isMonicOfDegree p
        result.dropLast lead inverse inverseLaw).monic
      rw [decomposition] at monic
      exact monic
    have resultPolynomial :
        fromCoefficients (castCoefficients p result) =
          EuclideanDomain.gcd
            (fromCoefficients (castCoefficients p right))
            (fromCoefficients (castCoefficients p left)) := by
      rw [normalizeFieldArray_polynomial]
      exact (sourceGcdNormalized_correct p left right).symm
    right
    change (fromCoefficients (castCoefficients p
      (multiplyIntegerLoops p result [inverse]))).Monic ∧
      ∃ scalar : ZMod p, scalar ≠ 0 ∧
        fromCoefficients (castCoefficients p
          (multiplyIntegerLoops p result [inverse])) =
          EuclideanDomain.gcd
            (fromCoefficients (castCoefficients p right))
            (fromCoefficients (castCoefficients p left)) * C scalar
    refine ⟨resultMonic, (inverse : ZMod p), ?_, ?_⟩
    · intro inverseZero
      simp [inverseZero] at inverseLaw
    · rw [multiplyIntegerLoops_correct, resultPolynomial]
      simp [castCoefficients, fromCoefficients_cons, fromCoefficients_empty]

/-- The total gcd's returned factor divides both source operands. This is
    the mathematical content of the hosts' factor-divisibility checks. -/
theorem sourceMonicGcd_dvd_inputs (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) :
    let output := fromCoefficients
      (castCoefficients p (sourceMonicGcd p left right))
    output ∣ fromCoefficients (castCoefficients p right) ∧
      output ∣ fromCoefficients (castCoefficients p left) := by
  let a := fromCoefficients (castCoefficients p right)
  let b := fromCoefficients (castCoefficients p left)
  let g := EuclideanDomain.gcd a b
  let output := fromCoefficients
    (castCoefficients p (sourceMonicGcd p left right))
  have dividesA : g ∣ a := EuclideanDomain.gcd_dvd_left a b
  have dividesB : g ∣ b := EuclideanDomain.gcd_dvd_right a b
  have scaledDivides (target : Polynomial (ZMod p))
      (scalar : ZMod p) (nonzero : scalar ≠ 0)
      (scaled : output = g * C scalar)
      (divides : g ∣ target) : output ∣ target := by
    obtain ⟨quotient, reconstruction⟩ := divides
    have inverseLaw : C scalar * C scalar⁻¹ =
        (1 : Polynomial (ZMod p)) := by
      rw [← map_mul, mul_inv_cancel₀ nonzero, map_one]
    refine ⟨C scalar⁻¹ * quotient, ?_⟩
    calc
      target = g * quotient := reconstruction
      _ = (g * C scalar) * (C scalar⁻¹ * quotient) := by
        calc
          g * quotient = g * ((C scalar * C scalar⁻¹) * quotient) := by
            rw [inverseLaw, _root_.one_mul]
          _ = (g * C scalar) * (C scalar⁻¹ * quotient) := by ring
      _ = output * (C scalar⁻¹ * quotient) := by rw [scaled]
  change output ∣ a ∧ output ∣ b
  rcases sourceMonicGcd_spec p left right with
    ⟨outputZero, gcdZero⟩ | ⟨_, scalar, nonzero, scaled⟩
  · change output = 0 at outputZero
    change g = 0 at gcdZero
    have outputEq : output = g := by rw [outputZero, gcdZero]
    exact ⟨by rw [outputEq]; exact dividesA,
      by rw [outputEq]; exact dividesB⟩
  · exact ⟨scaledDivides a scalar nonzero scaled dividesA,
      scaledDivides b scalar nonzero scaled dividesB⟩

/-- A unit mathematical gcd yields the hosts' literal singleton `[1]`,
    rather than only a polynomial that happens to denote one. -/
theorem sourceMonicGcd_eq_one_of_gcd_isUnit (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int)
    (unit : IsUnit (EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p right))
      (fromCoefficients (castCoefficients p left)))) :
    sourceMonicGcd p left right = [1] := by
  have outputOne :
      fromCoefficients (castCoefficients p
        (sourceMonicGcd p left right)) = 1 := by
    rcases sourceMonicGcd_spec p left right with
      ⟨_, gcdZero⟩ | ⟨monic, scalar, nonzero, scaled⟩
    · rw [gcdZero] at unit
      exact False.elim (not_isUnit_zero unit)
    · have scalarUnit : IsUnit (C scalar : Polynomial (ZMod p)) :=
        Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr nonzero)
      have outputUnit : IsUnit (fromCoefficients (castCoefficients p
          (sourceMonicGcd p left right))) := by
        rw [scaled]
        exact unit.mul scalarUnit
      exact monic.eq_one_of_isUnit outputUnit
  have canonical := sourceMonicGcd_canonical p left right
  exact canonical.symm.trans
    ((normalizeFieldArray_eq_one_iff_polynomial_one p
      (sourceMonicGcd p left right)).2 outputOne)

theorem sourceMonicGcd_eq_one_iff_gcd_isUnit (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int) :
    sourceMonicGcd p left right = [1] ↔
      IsUnit (EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p right))
        (fromCoefficients (castCoefficients p left))) := by
  constructor
  · intro outputArrayOne
    have outputPolynomialOne :
        fromCoefficients (castCoefficients p
          (sourceMonicGcd p left right)) = 1 := by
      rw [outputArrayOne]
      simp [castCoefficients, fromCoefficients_cons,
        fromCoefficients_empty]
    rcases sourceMonicGcd_spec p left right with
      ⟨outputZero, _⟩ | ⟨_, scalar, _, scaled⟩
    · rw [outputPolynomialOne] at outputZero
      exact False.elim (one_ne_zero outputZero)
    · apply isUnit_iff_dvd_one.mpr
      refine ⟨C scalar, ?_⟩
      rw [← outputPolynomialOne]
      exact scaled
  · exact sourceMonicGcd_eq_one_of_gcd_isUnit p left right

/-- A proved polynomial divisor yields a literal empty remainder after the
    source divider's reduced-and-trimmed canonicalization. -/
theorem sourceDivisionResult_normalized_remainder_nil_of_dvd (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (divides :
      fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
        fromCoefficients (castCoefficients p input)) :
    normalizeFieldArray p
      (sourceDivisionResult p initial input lead inverseLead inverseLaw).2 =
        [] := by
  apply (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).2
  rw [sourceDivisionResult_polynomial_mod p initial input lead inverseLead
    inverseLaw]
  exact EuclideanDomain.mod_eq_zero.mpr divides

/-- The source divider already returns canonical coefficients, so its
    divisible-result remainder is literally `[]`. -/
theorem sourceDivisionResult_remainder_nil_of_dvd (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (divides :
      fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
        fromCoefficients (castCoefficients p input)) :
    (sourceDivisionResult p initial input lead inverseLead inverseLaw).2 =
      [] := by
  have canonical := sourceDivisionResult_remainder_canonical p initial input
    lead inverseLead inverseLaw
  have empty := sourceDivisionResult_normalized_remainder_nil_of_dvd p
    initial input lead inverseLead inverseLaw divides
  exact canonical.symm.trans empty

/-- A nonzero factor computed by the total gcd route passes the two
    source-shaped divisibility checks after quotient-array normalization.
    The inverse witness is exactly one returned by `manualInverseInt`. -/
theorem sourceMonicGcd_factor_division_checks (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int)
    (factorNonempty : sourceMonicGcd p left right ≠ []) :
    let factor := sourceMonicGcd p left right
    let initial := factor.dropLast
    let lead := factor.getLast factorNonempty
    ∃ inverse : Int, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1,
        (sourceDivisionResult p initial right lead inverse inverseLaw).2 =
          [] ∧
        (sourceDivisionResult p initial left lead inverse inverseLaw).2 =
          [] := by
  let factor := sourceMonicGcd p left right
  let initial := factor.dropLast
  let lead := factor.getLast factorNonempty
  have canonical := sourceMonicGcd_canonical p left right
  have canonicalNonempty : normalizeFieldArray p factor ≠ [] := by
    rw [canonical]
    exact factorNonempty
  have leadNonzero : (lead : ZMod p) ≠ 0 := by
    have h := normalizeFieldArray_lead_nonzero p factor canonicalNonempty
    change normalizeFieldArray p factor = factor at canonical
    simp only [canonical] at h
    exact h
  obtain ⟨inverse, found, inverseLaw⟩ :=
    manualInverseInt_correct p lead leadNonzero
  have decomposition : initial ++ [lead] = factor :=
    List.dropLast_append_getLast factorNonempty
  have divides := sourceMonicGcd_dvd_inputs p left right
  refine ⟨inverse, found, inverseLaw, ?_, ?_⟩
  · apply sourceDivisionResult_remainder_nil_of_dvd
    change fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
      fromCoefficients (castCoefficients p right)
    rw [decomposition]
    exact divides.1
  · apply sourceDivisionResult_remainder_nil_of_dvd
    change fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
      fromCoefficients (castCoefficients p left)
    rw [decomposition]
    exact divides.2

theorem sourceDivisionResult_manualInverse_exact (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int) (lead : Int)
    (nonzero : (lead : ZMod p) ≠ 0) :
    ∃ inverse, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1,
        let result := sourceDivisionResult p initial input lead inverse inverseLaw
        let psi := fromCoefficients (castCoefficients p
          (normalizeIntegerCoefficients p (initial ++ [lead]) inverse))
        let value := fromCoefficients (castCoefficients p input)
        fromCoefficients (castCoefficients p result.2) = value %ₘ psi ∧
          fromCoefficients (castCoefficients p result.1) *
            C (lead : ZMod p) = value /ₘ psi := by
  obtain ⟨inverse, found, inverseLaw⟩ :=
    manualInverseInt_correct p lead nonzero
  exact ⟨inverse, found, inverseLaw,
    sourceDivisionResult_exact p initial input lead inverse inverseLaw⟩

/-- Canonical reduced coefficient arrays have a unique polynomial representation. -/
theorem normalizeFieldArray_eq_of_polynomial_eq (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int)
    (equal : fromCoefficients (castCoefficients p left) =
      fromCoefficients (castCoefficients p right)) :
    normalizeFieldArray p left = normalizeFieldArray p right := by
  let a := normalizeFieldArray p left
  let b := normalizeFieldArray p right
  have polynomial : fromCoefficients (castCoefficients p a) =
      fromCoefficients (castCoefficients p b) := by
    simpa only [a, b, normalizeFieldArray_polynomial] using equal
  by_cases emptyA : a = []
  · have emptyB : b = [] := by
      apply (normalizeFieldArray_eq_nil_iff_polynomial_zero p right).2
      rw [← normalizeFieldArray_polynomial, ← polynomial, emptyA]
      rfl
    simpa only [a, b] using emptyA.trans emptyB.symm
  have nonemptyB : b ≠ [] := by
    intro emptyB
    have zeroB : fromCoefficients (castCoefficients p b) = 0 := by
      rw [emptyB]; rfl
    have zeroA : fromCoefficients (castCoefficients p a) = 0 :=
      polynomial.trans zeroB
    exact emptyA ((normalizeFieldArray_eq_nil_iff_polynomial_zero p left).2
      (by simpa only [a, normalizeFieldArray_polynomial] using zeroA))
  have degreeA := normalizeFieldArray_natDegree p left emptyA
  have degreeB := normalizeFieldArray_natDegree p right nonemptyB
  have sameLength : a.length = b.length := by
    change (fromCoefficients (castCoefficients p a)).natDegree = a.length - 1 at degreeA
    change (fromCoefficients (castCoefficients p b)).natDegree = b.length - 1 at degreeB
    rw [polynomial] at degreeA
    have positiveA := List.length_pos_of_ne_nil emptyA
    have positiveB := List.length_pos_of_ne_nil nonemptyB
    omega
  apply List.ext_getElem sameLength
  intro index withinA withinB
  have coefficient : (a[index] : ZMod p) = (b[index] : ZMod p) := by
    have ca := fromCoefficients_coeff_in_range (castCoefficients p a) index
      (by simpa [castCoefficients_length] using withinA)
    have cb := fromCoefficients_coeff_in_range (castCoefficients p b) index
      (by simpa [castCoefficients_length] using withinB)
    have cells := ca.symm.trans
      ((congrArg (fun q : Polynomial (ZMod p) => q.coeff index) polynomial).trans cb)
    rw [castCoefficients_get p a index withinA,
      castCoefficients_get p b index withinB] at cells
    simpa only [List.get_eq_getElem] using cells
  have ra := normalizeFieldArray_mem_reduced p left a[index]
    (List.getElem_mem withinA)
  have rb := normalizeFieldArray_mem_reduced p right b[index]
    (List.getElem_mem withinB)
  have residues := (ZMod.intCast_eq_intCast_iff' _ _ p).mp coefficient
  exact ra.symm.trans (residues.trans rb)
/-- The source divider returns canonical quotient cells as well as a canonical remainder. -/
theorem sourceDivisionResult_quotient_canonical (p : Nat)
    [Fact (Nat.Prime p)] (initial input : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    normalizeFieldArray p
      (sourceDivisionResult p initial input lead inverseLead inverseLaw).1 =
        (sourceDivisionResult p initial input lead inverseLead inverseLaw).1 := by
  unfold sourceDivisionResult
  exact normalizeFieldArray_idempotent p _

theorem sourceDivisionResult_factor_reconstruction (p : Nat)
    [Fact (Nat.Prime p)] (initial parent : List Int)
    (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (empty :
      (sourceDivisionResult p initial parent lead inverseLead inverseLaw).2 = []) :
    multiplyIntegerLoops p (initial ++ [lead])
      (sourceDivisionResult p initial parent lead inverseLead inverseLaw).1 =
        parent := by
  have reconstruction := (sourceDivisionResult_certificate p initial parent
    lead inverseLead inverseLaw).1
  rw [empty] at reconstruction
  simp only [castCoefficients, fromCoefficients_empty, zero_add] at reconstruction
  have canonicalProduct := normalizeFieldArray_multiplyIntegerLoops p
    (initial ++ [lead])
    (sourceDivisionResult p initial parent lead inverseLead inverseLaw).1
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p
    (multiplyIntegerLoops p (initial ++ [lead])
      (sourceDivisionResult p initial parent lead inverseLead inverseLaw).1)
    parent (by simpa only [multiplyIntegerLoops_correct] using reconstruction)
  rw [canonicalProduct, parentCanonical] at arrays
  exact arrays
/-- A proper canonical factor forces the literal source quotient to be nonconstant. -/
theorem canonical_factor_quotient_long (p : Nat)
    [Fact (Nat.Prime p)] (parent factor quotient : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (factorCanonical : normalizeFieldArray p factor = factor)
    (quotientCanonical : normalizeFieldArray p quotient = quotient)
    (reconstruction : multiplyIntegerLoops p factor quotient = parent)
    (factorLong : 1 < factor.length)
    (proper : factor.length < parent.length) :
    1 < quotient.length := by
  have factorNonempty : factor ≠ [] := by intro h; simp [h] at factorLong
  have parentNonempty : parent ≠ [] := by intro h; simp [h] at proper
  have factorPolyNonzero :
      fromCoefficients (castCoefficients p factor) ≠ 0 := by
    intro zero
    have normalizedEmpty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p factor).2 zero
    rw [factorCanonical] at normalizedEmpty
    exact factorNonempty normalizedEmpty
  have parentPolyNonzero :
      fromCoefficients (castCoefficients p parent) ≠ 0 := by
    intro zero
    have normalizedEmpty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p parent).2 zero
    rw [parentCanonical] at normalizedEmpty
    exact parentNonempty normalizedEmpty
  have polynomial :
      fromCoefficients (castCoefficients p factor) *
      fromCoefficients (castCoefficients p quotient) =
      fromCoefficients (castCoefficients p parent) := by
    simpa only [multiplyIntegerLoops_correct] using
      congrArg (fun values : List Int =>
        fromCoefficients (castCoefficients p values)) reconstruction
  have quotientPolyNonzero :
      fromCoefficients (castCoefficients p quotient) ≠ 0 := by
    intro zero
    rw [zero, mul_zero] at polynomial
    exact parentPolyNonzero polynomial.symm
  have quotientNonempty : quotient ≠ [] := by
    intro empty
    rw [empty, castCoefficients, fromCoefficients_empty] at quotientPolyNonzero
    exact quotientPolyNonzero rfl
  have parentDegree := normalizeFieldArray_natDegree p parent
    (by simpa only [parentCanonical] using parentNonempty)
  have factorDegree := normalizeFieldArray_natDegree p factor
    (by simpa only [factorCanonical] using factorNonempty)
  have quotientDegree := normalizeFieldArray_natDegree p quotient
    (by simpa only [quotientCanonical] using quotientNonempty)
  rw [parentCanonical] at parentDegree
  rw [factorCanonical] at factorDegree
  rw [quotientCanonical] at quotientDegree
  have sumDegree := Polynomial.natDegree_mul factorPolyNonzero quotientPolyNonzero
  rw [polynomial] at sumDegree
  omega
/-- The gcd route supplies both literal factor checks and the proper-child guards. -/
theorem sourceMonicGcd_proper_factor_certificate (p : Nat)
    [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (factorLong : 1 < (sourceMonicGcd p norm parent).length)
    (proper : (sourceMonicGcd p norm parent).length < parent.length) :
    let factor := sourceMonicGcd p norm parent
    let initial := factor.dropLast
    let lead := factor.getLast (by
      have long : 1 < factor.length := factorLong
      intro h
      simp [h] at long)
    ∃ inverse : Int, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverse : ZMod p) = 1,
        let quotient := (sourceDivisionResult p initial parent lead inverse inverseLaw).1
        let parentRemainder := (sourceDivisionResult p initial parent lead inverse inverseLaw).2
        let normRemainder := (sourceDivisionResult p initial norm lead inverse inverseLaw).2
        parentRemainder = [] ∧ normRemainder = [] ∧
          multiplyIntegerLoops p factor quotient = parent ∧
          1 < quotient.length ∧
          ∃ nonempty : quotient ≠ [],
            ((quotient.getLast nonempty : Int) : ZMod p) ≠ 0 := by
  let factor := sourceMonicGcd p norm parent
  have nonempty : factor ≠ [] := by
    intro h
    simp [factor, h] at factorLong
  obtain ⟨inverse, found, inverseLaw, parentEmpty, normEmpty⟩ :=
    sourceMonicGcd_factor_division_checks p norm parent nonempty
  let initial := factor.dropLast
  let lead := factor.getLast nonempty
  let quotient := (sourceDivisionResult p initial parent lead inverse inverseLaw).1
  have factorDecomposition : initial ++ [lead] = factor :=
    List.dropLast_append_getLast nonempty
  have reconstruction : multiplyIntegerLoops p factor quotient = parent := by
    rw [← factorDecomposition]
    exact sourceDivisionResult_factor_reconstruction p initial parent lead inverse
      inverseLaw parentCanonical parentEmpty
  have quotientCanonical : normalizeFieldArray p quotient = quotient :=
    sourceDivisionResult_quotient_canonical p initial parent lead inverse inverseLaw
  have quotientLong : 1 < quotient.length :=
    canonical_factor_quotient_long p parent factor quotient parentCanonical
      (sourceMonicGcd_canonical p norm parent) quotientCanonical
      reconstruction factorLong proper
  have quotientNonempty : quotient ≠ [] := by
    intro h
    simp [h] at quotientLong
  have topNonzero :
      ((quotient.getLast quotientNonempty : Int) : ZMod p) ≠ 0 := by
    have h := normalizeFieldArray_lead_nonzero p quotient
      (by simpa only [quotientCanonical] using quotientNonempty)
    simpa only [quotientCanonical] using h
  exact ⟨inverse, found, inverseLaw, parentEmpty, normEmpty,
    reconstruction, quotientLong, quotientNonempty, topNonzero⟩

/-- A nonzero parent makes its computed gcd nonzero; unit and proper tests imply both child guards. -/
theorem sourceMonicGcd_nonzero_of_parent_nonzero (p : Nat)
    [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentNonzero : fromCoefficients (castCoefficients p parent) ≠ 0) :
    fromCoefficients (castCoefficients p (sourceMonicGcd p norm parent)) ≠ 0 := by
  intro zero
  have divides := (sourceMonicGcd_dvd_inputs p norm parent).1
  rw [zero] at divides
  exact parentNonzero (zero_dvd_iff.mp divides)

theorem sourceMonicGcd_nonunit_long (p : Nat)
    [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentNonzero : fromCoefficients (castCoefficients p parent) ≠ 0)
    (notOne : sourceMonicGcd p norm parent ≠ [1]) :
    1 < (sourceMonicGcd p norm parent).length := by
  let factor := sourceMonicGcd p norm parent
  have factorPolyNonzero := sourceMonicGcd_nonzero_of_parent_nonzero
    p norm parent parentNonzero
  have factorNonempty : factor ≠ [] := by
    intro empty
    apply factorPolyNonzero
    change fromCoefficients (castCoefficients p factor) = 0
    rw [empty]
    rfl
  have canonical : normalizeFieldArray p factor = factor :=
    sourceMonicGcd_canonical p norm parent
  have degree := normalizeFieldArray_natDegree p factor
    (by rw [canonical]; exact factorNonempty)
  rw [canonical] at degree
  by_contra short
  have factorShort : ¬ 1 < factor.length := short
  have lengthOne : factor.length = 1 := by
    have positive := List.length_pos_of_ne_nil factorNonempty
    omega
  have degreeZero : (fromCoefficients (castCoefficients p factor)).natDegree = 0 := by
    rw [lengthOne] at degree
    simpa using degree
  have unit : IsUnit (fromCoefficients (castCoefficients p factor)) := by
    apply Polynomial.isUnit_iff_degree_eq_zero.mpr
    rw [Polynomial.degree_eq_natDegree factorPolyNonzero, degreeZero]
    rfl
  rcases sourceMonicGcd_spec p norm parent with
    ⟨outputZero, _⟩ | ⟨monic, _, _, _⟩
  · exact factorPolyNonzero outputZero
  · have polynomialOne := monic.eq_one_of_isUnit unit
    have arrayOne := (normalizeFieldArray_eq_one_iff_polynomial_one p factor).2 polynomialOne
    rw [canonical] at arrayOne
    exact notOne arrayOne

theorem sourceMonicGcd_proper_length (p : Nat)
    [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (notParent : sourceMonicGcd p norm parent ≠ parent) :
    (sourceMonicGcd p norm parent).length < parent.length := by
  let factor := sourceMonicGcd p norm parent
  have parentNonzero := parentMonic.ne_zero
  have factorPolyNonzero := sourceMonicGcd_nonzero_of_parent_nonzero
    p norm parent parentNonzero
  have factorNonempty : factor ≠ [] := by
    intro empty
    apply factorPolyNonzero
    change fromCoefficients (castCoefficients p factor) = 0
    rw [empty]
    rfl
  have factorCanonical : normalizeFieldArray p factor = factor :=
    sourceMonicGcd_canonical p norm parent
  have parentNonempty : parent ≠ [] := by
    intro empty
    apply parentNonzero
    rw [empty]
    rfl
  have factorDegree := normalizeFieldArray_natDegree p factor
    (by rw [factorCanonical]; exact factorNonempty)
  rw [factorCanonical] at factorDegree
  have parentDegree := normalizeFieldArray_natDegree p parent
    (by rw [parentCanonical]; exact parentNonempty)
  rw [parentCanonical] at parentDegree
  have divides := (sourceMonicGcd_dvd_inputs p norm parent).1
  have degreeLe := Polynomial.natDegree_le_of_dvd divides parentNonzero
  have factorMonic : (fromCoefficients (castCoefficients p factor)).Monic := by
    rcases sourceMonicGcd_spec p norm parent with
      ⟨outputZero, _⟩ | ⟨monic, _, _, _⟩
    · exact False.elim (factorPolyNonzero outputZero)
    · exact monic
  have unequal : fromCoefficients (castCoefficients p factor) ≠
      fromCoefficients (castCoefficients p parent) := by
    intro equal
    have arrays := normalizeFieldArray_eq_of_polynomial_eq p factor parent equal
    rw [factorCanonical, parentCanonical] at arrays
    exact notParent arrays
  have strictDegree :
      (fromCoefficients (castCoefficients p factor)).natDegree <
        (fromCoefficients (castCoefficients p parent)).natDegree := by
    apply lt_of_le_of_ne degreeLe
    intro equal
    have equality := Polynomial.eq_of_dvd_of_natDegree_le_of_leadingCoeff
      divides (le_of_eq equal.symm)
      (by rw [factorMonic.leadingCoeff, parentMonic.leadingCoeff])
    exact unequal equality
  change (fromCoefficients (castCoefficients p factor)).natDegree <
    (fromCoefficients (castCoefficients p parent)).natDegree at strictDegree
  have lengthEq : factor.length = (sourceMonicGcd p norm parent).length := rfl
  rw [lengthEq] at factorDegree
  omega

/-- A whole-modulus gcd cannot hide a nonzero reduced norm below the modulus degree. -/
theorem sourceMonicGcd_whole_forces_norm_empty (p : Nat)
    [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (normCanonical : normalizeFieldArray p norm = norm)
    (parentNonempty : parent ≠ [])
    (normShort : norm.length < parent.length)
    (whole : sourceMonicGcd p norm parent = parent) :
    norm = [] := by
  have divides : fromCoefficients (castCoefficients p parent) ∣
      fromCoefficients (castCoefficients p norm) := by
    simpa only [whole] using (sourceMonicGcd_dvd_inputs p norm parent).2
  have parentDegree := normalizeFieldArray_natDegree p parent
    (by rw [parentCanonical]; exact parentNonempty)
  rw [parentCanonical] at parentDegree
  by_contra nonempty
  have normDegree := normalizeFieldArray_natDegree p norm
    (by rw [normCanonical]; exact nonempty)
  rw [normCanonical] at normDegree
  have normPolyNonzero : fromCoefficients (castCoefficients p norm) ≠ 0 := by
    intro zero
    have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p norm).2 zero
    rw [normCanonical] at empty
    exact nonempty empty
  have degreeLe := Polynomial.natDegree_le_of_dvd divides normPolyNonzero
  have normPositive := List.length_pos_of_ne_nil nonempty
  have parentPositive := List.length_pos_of_ne_nil parentNonempty
  omega

/-- The source sweep preserves modular reduction in every cell, including skipped rows. -/
theorem integerArraySweepSkip_preserves_reduced (p : Nat)
    (modulusLow : List Int) (degree count : Nat)
    (values : List Int) (available : count ≤ values.length)
    (lowLength : modulusLow.length = degree)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    ∀ value ∈ integerArraySweepSkip p modulusLow degree count values
      available lowLength, value % (p : Int) = value := by
  induction count generalizing values with
  | zero => simpa [integerArraySweepSkip] using reduced
  | succ index ih =>
      by_cases step : degree ≤ index
      · let indexInRange : index < values.length := by omega
        let lead := values.get ⟨index, indexInRange⟩
        by_cases zero : lead = 0
        · have zeroCell : values[index] = 0 := by
            simpa only [lead, List.get_eq_getElem] using zero
          simpa [integerArraySweepSkip, step, zeroCell] using
            ih values (by omega) reduced
        · let rowFits : index - degree + modulusLow.length ≤ values.length := by
            rw [lowLength]
            omega
          have nonzeroCell : values[index] ≠ 0 := by
            simpa only [lead, List.get_eq_getElem] using zero
          let updated := subtractIntegerRow p values modulusLow
            (index - degree) lead rowFits
          have updatedReduced := subtractIntegerRow_preserves_reduced p values
            modulusLow (index - degree) lead rowFits reduced
          simpa [integerArraySweepSkip, step, lead, nonzeroCell, updated] using
            ih updated (by rw [subtractIntegerRow_length]; omega) updatedReduced
      · simpa [integerArraySweepSkip, step] using
          ih values (by omega) reduced

theorem integerArrayResultSkip_preserves_reduced (p : Nat)
    (modulusLow values : List Int)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    ∀ value ∈ integerArrayResultSkip p modulusLow values,
      value % (p : Int) = value := by
  intro value member
  unfold integerArrayResultSkip at member
  have inSweep := List.mem_of_mem_take member
  exact integerArraySweepSkip_preserves_reduced p modulusLow
    modulusLow.length values.length values (le_refl _) rfl reduced value inSweep

/-- Trimming an already reduced source array produces its canonical
    coefficient representation. -/
theorem normalizeFieldArray_trim_of_reduced (p : Nat) (values : List Int)
    (reduced : ∀ value ∈ values, value % (p : Int) = value) :
    normalizeFieldArray p (trimIntegerHighZeros values) =
      trimIntegerHighZeros values := by
  rw [normalizeFieldArray, reduceIntegerCoefficients_of_reduced p _
    (trimIntegerHighZeros_preserves_reduced p values reduced)]
  exact trimIntegerHighZeros_idempotent values

/-- A unit source gcd yields the mathematical inverse needed for a signed-root split. -/
theorem sourceMonicGcd_one_has_bezout (p : Nat)
    [Fact (Nat.Prime p)] (value parent : List Int)
    (unit : sourceMonicGcd p value parent = [1]) :
    ∃ inverse quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value) * inverse =
        fromCoefficients (castCoefficients p parent) * quotient + 1 := by
  have gcdUnit := (sourceMonicGcd_eq_one_iff_gcd_isUnit p value parent).mp unit
  have coprime : IsCoprime
      (fromCoefficients (castCoefficients p parent))
      (fromCoefficients (castCoefficients p value)) :=
    EuclideanDomain.gcd_isUnit_iff.mp gcdUnit
  rcases coprime with ⟨negativeQuotient, inverse, identity⟩
  refine ⟨inverse, -negativeQuotient, ?_⟩
  linear_combination identity

end Cryptopals.SchoofIntBridge
