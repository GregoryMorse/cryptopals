import RSA61CrtSignedWork

set_option autoImplicit false
set_option Elab.async false

/-! Branch-sensitive specified bit charge for a source generalized-CRT step. -/
namespace Cryptopals.RSA61CrtStepWork

open Cryptopals.EuclideanWorkBound
open Cryptopals.SchoofCrtStepWork
open Cryptopals.RSA61CrtSignedBounds
open Cryptopals.RSA61CrtSignedWork
open Cryptopals.RSA61CrtEuclidCoreWork

def headCost (x residue : Int) (m n common : Nat) : Nat :=
  charge residue x + charge (residue - x) common +
    divisionCharge m common + divisionCharge n common +
    divisionCharge (m / common) (n / common) + 100

theorem head_cost_le (x residue : Int) (m n common : Nat)
    (canonical : SubgroupCrt57.Canonical (x, m))
    (residueRange : 0 <= residue ∧ residue < (n : Int))
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128)
    (commonBound : common < 2 ^ 128) :
    headCost x residue m n common <= 330345 := by
  have mBits : m.size <= 128 := Nat.size_le.mpr mBound
  have nBits : n.size <= 128 := Nat.size_le.mpr nBound
  have commonBits : common.size <= 128 := Nat.size_le.mpr commonBound
  have xBits : x.natAbs.size <= 128 :=
    canonical_bits x m 128 ⟨canonical.2.1, canonical.2.2⟩ mBits
  have residueBits : residue.natAbs.size <= 128 :=
    canonical_bits residue n 128 residueRange nBits
  have xCap : x < ((2 ^ 128 : Nat) : Int) := by
    have bound : (m : Int) < (2 ^ 128 : Nat) := by exact_mod_cast mBound
    omega
  have residueCap : residue < ((2 ^ 128 : Nat) : Int) := by
    have bound : (n : Int) < (2 ^ 128 : Nat) := by exact_mod_cast nBound
    omega
  have differenceBound := difference_abs_bound x residue (2 ^ 128)
    ⟨canonical.2.1, xCap⟩ ⟨residueRange.1, residueCap⟩
  have differenceBits : (residue - x).natAbs.size <= 128 :=
    Nat.size_le.mpr differenceBound
  have first := charge_bound residue x 128 residueBits xBits
  have second := charge_bound (residue - x) (common : Int) 128
    differenceBits (by simpa only [Int.natAbs_natCast] using commonBits)
  have third := division_charge_bound m common 128 mBound commonBound
  have fourth := division_charge_bound n common 128 nBound commonBound
  have dividedM : m / common < 2 ^ 128 :=
    (Nat.div_le_self m common).trans_lt mBound
  have dividedN : n / common < 2 ^ 128 :=
    (Nat.div_le_self n common).trans_lt nBound
  have fifth := division_charge_bound (m / common) (n / common)
    128 dividedM dividedN
  unfold headCost
  omega


def stepCharge (x residue : Int) (m n : Nat) : Nat :=
  if n = 0 then 1 else
    let common := SubgroupArithmetic57.gcdLoop m n
    let difference := residue - x
    let head := headCost x residue m n common
    let core := coreCharge m n
    if Ne (difference % (common : Int)) 0 then core + head else
      let reduced := n / common
      if reduced = 1 then core + head else
        match SubgroupArithmetic57.inverse (m / common) reduced with
        | none => core + head
        | some inv => core + signedCost x residue inv m n common

def stepCounted (state : SubgroupCrt57.State)
    (input : SubgroupCrt57.Congruence) :
    Prod (Option SubgroupCrt57.State) Nat :=
  (SubgroupCrt57.step state input,
    stepCharge state.1 input.1 state.2 input.2)

theorem step_counted_value (state : SubgroupCrt57.State)
    (input : SubgroupCrt57.Congruence) :
    (stepCounted state input).1 = SubgroupCrt57.step state input := rfl

theorem step_charge_le (x residue : Int) (m n : Nat)
    (canonical : SubgroupCrt57.Canonical (x, m))
    (residueRange : 0 <= residue ∧ residue < (n : Int))
    (nPositive : 0 < n)
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128) :
    stepCharge x residue m n <= 132823762 := by
  let common := SubgroupArithmetic57.gcdLoop m n
  have commonEq : common = Nat.gcd m n :=
    SubgroupArithmetic57.gcd_loop_correct m n
  have commonBound : common < 2 ^ 128 := by
    rw [commonEq]
    exact (Nat.gcd_le_right m nPositive).trans_lt nBound
  have coreWork := core_charge_128_numeric m n
    canonical.1 nPositive mBound nBound
  have headWork := head_cost_le x residue m n common
    canonical residueRange mBound nBound commonBound
  dsimp only [common] at headWork
  have nNonzero : Ne n 0 := by omega
  by_cases conflict : Ne ((residue - x) %
    (SubgroupArithmetic57.gcdLoop m n : Int)) 0
  case pos =>
    simp only [stepCharge, ite_eq_right nNonzero, ite_eq_left conflict]
    omega
  case neg =>
    have compatible : (residue - x) %
        (SubgroupArithmetic57.gcdLoop m n : Int) = 0 :=
      not_ne_iff.mp conflict
    by_cases reducedOne : n / SubgroupArithmetic57.gcdLoop m n = 1
    case pos =>
      simp only [stepCharge, ite_eq_right nNonzero,
        ite_eq_right conflict, ite_eq_left reducedOne]
      omega
    case neg =>
      cases inverseResult : SubgroupArithmetic57.inverse
          (m / SubgroupArithmetic57.gcdLoop m n)
          (n / SubgroupArithmetic57.gcdLoop m n) with
      | none =>
          simp only [stepCharge, ite_eq_right nNonzero,
            ite_eq_right conflict, ite_eq_right reducedOne,
            inverseResult]
          omega
      | some inv =>
          have signedWork := source_step_signed_cost_le x residue inv m n
            canonical residueRange nPositive mBound nBound
            compatible inverseResult
          simp only [stepCharge, ite_eq_right nNonzero,
            ite_eq_right conflict, ite_eq_right reducedOne,
            inverseResult]
          omega


def foldStep : List SubgroupCrt57.Congruence ->
    SubgroupCrt57.State -> Prod (Option SubgroupCrt57.State) Nat
  | [], state => (some state, 0)
  | input :: rest, state =>
      let head := stepCharge state.1 input.1 state.2 input.2
      match SubgroupCrt57.step state input with
      | none => (none, head)
      | some next =>
          let tail := foldStep rest next
          (tail.1, head + tail.2)

theorem fold_step_value (inputs : List SubgroupCrt57.Congruence)
    (state : SubgroupCrt57.State) :
    (foldStep inputs state).1 = SubgroupCrt57.fold inputs state := by
  induction inputs generalizing state with
  | nil => rfl
  | cons input rest ih =>
      rw [foldStep, SubgroupCrt57.fold]
      cases result : SubgroupCrt57.step state input with
      | none => rfl
      | some next => exact ih next

theorem fold_step_work_le (inputs : List SubgroupCrt57.Congruence)
    (state : SubgroupCrt57.State) (period : Nat)
    (canonical : SubgroupCrt57.Canonical state)
    (periodPositive : 0 < period)
    (stateDvd : Dvd.dvd state.2 period)
    (periodBound : period < 2 ^ 128)
    (valid : forall input, input ∈ inputs ->
      (0 <= input.1 ∧ input.1 < (input.2 : Int)) ∧
      (0 < input.2 ∧ Dvd.dvd input.2 period)) :
    (foldStep inputs state).2 <= inputs.length * 132823762 := by
  induction inputs generalizing state with
  | nil => rfl
  | cons input rest ih =>
      have headValid := valid input (by simp)
      have tailValid : forall value, value ∈ rest ->
          (0 <= value.1 ∧ value.1 < (value.2 : Int)) ∧
          (0 < value.2 ∧ Dvd.dvd value.2 period) := by
        intro value member
        exact valid value (by simp [member])
      have mBound : state.2 < 2 ^ 128 :=
        (Nat.le_of_dvd periodPositive stateDvd).trans_lt periodBound
      have nBound : input.2 < 2 ^ 128 :=
        (Nat.le_of_dvd periodPositive headValid.2.2).trans_lt periodBound
      have headWork := step_charge_le state.1 input.1 state.2 input.2
        canonical headValid.1 headValid.2.1 mBound nBound
      by_cases conflict : Ne ((input.1 - state.1) %
          (Nat.gcd state.2 input.2 : Int)) 0
      case pos =>
        have rejected := SubgroupCrt57.step_rejects_conflict
          state.1 input.1 state.2 input.2 conflict
        rw [foldStep, rejected]
        simp only [List.length_cons]
        omega
      case neg =>
        have compatible : (input.1 - state.1) %
            (Nat.gcd state.2 input.2 : Int) = 0 :=
          not_ne_iff.mp conflict
        obtain ⟨output, returned, nextCanonical, _, _⟩ :=
          SubgroupCrt57.step_succeeds_of_compatible
            state.1 input.1 state.2 input.2 canonical
            headValid.2.1 compatible
        have nextDvd : Dvd.dvd (Nat.lcm state.2 input.2) period :=
          Nat.lcm_dvd stateDvd headValid.2.2
        have tail := ih (output, Nat.lcm state.2 input.2)
          nextCanonical nextDvd tailValid
        rw [foldStep, returned]
        simp only [List.length_cons]
        omega


def runStep (inputs : List SubgroupCrt57.Congruence) :
    Prod (Option SubgroupCrt57.State) Nat :=
  if inputs = [] then (none, 0) else foldStep inputs (0, 1)

theorem run_step_value (inputs : List SubgroupCrt57.Congruence) :
    (runStep inputs).1 = SubgroupCrt57.run inputs := by
  by_cases empty : inputs = []
  case pos =>
    subst inputs
    rfl
  case neg =>
    simp only [runStep, SubgroupCrt57.run, ite_eq_right empty]
    exact fold_step_value inputs (0, 1)

theorem records_step_work_le (exponent period : Nat)
    (factors : List Nat) (periodPositive : 0 < period)
    (periodBound : period < 2 ^ 128)
    (valid : forall factor, factor ∈ factors ->
      0 < factor ∧ Dvd.dvd factor period) :
    (foldStep (RSA61CrtEuclidCoreWork.recordsFor exponent factors)
      (0, 1)).2 <= factors.length * 132823762 := by
  have initial : SubgroupCrt57.Canonical (0, 1) := by decide
  have inputValid : forall input,
      input ∈ RSA61CrtEuclidCoreWork.recordsFor exponent factors ->
      (0 <= input.1 ∧ input.1 < (input.2 : Int)) ∧
      (0 < input.2 ∧ Dvd.dvd input.2 period) := by
    intro input member
    unfold RSA61CrtEuclidCoreWork.recordsFor at member
    obtain ⟨factor, inside, same⟩ := List.mem_map.mp member
    subst input
    have factorValid := valid factor inside
    exact ⟨⟨Nat.cast_nonneg _,
      by
        change ((exponent % factor : Nat) : Int) < (factor : Int)
        exact_mod_cast Nat.mod_lt exponent factorValid.1⟩,
      factorValid⟩
  have work := fold_step_work_le
    (RSA61CrtEuclidCoreWork.recordsFor exponent factors)
    (0, 1) period initial periodPositive (one_dvd period)
    periodBound inputValid
  simpa only [RSA61CrtEuclidCoreWork.recordsFor,
    List.length_map] using work


theorem two_record_step_work_le
    (first second : SubgroupCrt57.Congruence)
    (firstPositive : 0 < first.2) (secondPositive : 0 < second.2)
    (firstRange : 0 <= first.1 ∧ first.1 < (first.2 : Int))
    (secondRange : 0 <= second.1 ∧ second.1 < (second.2 : Int))
    (firstBound : first.2 < 2 ^ 128)
    (secondBound : second.2 < 2 ^ 128) :
    (foldStep [first, second] (0, 1)).2 <= 265647524 := by
  have initial : SubgroupCrt57.Canonical (0, 1) := by decide
  have compatible : (first.1 - 0) %
      (Nat.gcd 1 first.2 : Int) = 0 := by simp
  obtain ⟨output, returned, nextCanonical, _, _⟩ :=
    SubgroupCrt57.step_succeeds_of_compatible
      0 first.1 1 first.2 initial firstPositive compatible
  have periodEq : Nat.lcm 1 first.2 = first.2 := by simp
  rw [periodEq] at returned nextCanonical
  have firstWork := step_charge_le 0 first.1 1 first.2
    initial firstRange firstPositive (by norm_num) firstBound
  have secondWork := step_charge_le output second.1 first.2 second.2
    nextCanonical secondRange secondPositive firstBound secondBound
  rw [foldStep, returned]
  cases secondStep : SubgroupCrt57.step (output, first.2) second with
  | none =>
      simp only [foldStep, secondStep]
      omega
  | some next =>
      simp only [foldStep, secondStep]
      omega

end Cryptopals.RSA61CrtStepWork
