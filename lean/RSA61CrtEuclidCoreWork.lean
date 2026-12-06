import EuclidInverseWork
import SubgroupCrt57

set_option autoImplicit false
set_option Elab.async false

/-! Conservative bit price for the two handwritten Euclidean calls
in a generalized-CRT step. Signed CRT arithmetic is not included. -/
namespace Cryptopals.RSA61CrtEuclidCoreWork

open SubgroupArithmetic57
open EuclideanWorkBound
open EuclidInverseWork

def coreCharge (m n : Nat) : Nat :=
  let common := gcdLoop m n
  cost m n + wrapperCost ((m / common) % (n / common)) (n / common)

theorem core_charge_128 (m n : Nat)
    (mPositive : 0 < m) (nPositive : 0 < n)
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128) :
    coreCharge m n <= (2 * 128 + 3) ^ 3 + inverseBudget 128 := by
  let common := gcdLoop m n
  have commonEq : common = Nat.gcd m n := gcd_loop_correct m n
  have commonPositive : 0 < common := by
    rw [commonEq]
    exact Nat.gcd_pos_of_pos_left n mPositive
  have reducedPositive : 0 < n / common := by
    rw [commonEq]
    exact Nat.div_gcd_pos_of_pos_right m nPositive
  have reducedBound : n / common < 2 ^ 128 :=
    (Nat.div_le_self n common).trans_lt nBound
  have valueBound : (m / common) % (n / common) <= n / common :=
    (Nat.mod_lt _ reducedPositive).le
  have gcdCost := cost_binary_bound m n 128 mBound nBound
  have inverseCost := wrapper_cost_bound ((m / common) % (n / common))
    (n / common) 128 reducedPositive valueBound reducedBound
  change cost m n + wrapperCost ((m / common) % (n / common))
    (n / common) <= (2 * 128 + 3) ^ 3 + inverseBudget 128
  omega


theorem core_charge_128_numeric (m n : Nat)
    (mPositive : 0 < m) (nPositive : 0 < n)
    (mBound : m < 2 ^ 128) (nBound : n < 2 ^ 128) :
    coreCharge m n <= 119423176 := by
  have work := core_charge_128 m n mPositive nPositive mBound nBound
  have cap : (2 * 128 + 3) ^ 3 + inverseBudget 128 = 119423176 := by
    norm_num [inverseBudget, budget, roundBudget]
  exact work.trans_eq cap

def foldCore : List SubgroupCrt57.Congruence ->
    SubgroupCrt57.State -> Prod (Option SubgroupCrt57.State) Nat
  | [], state => (some state, 0)
  | input :: rest, state =>
      let head := coreCharge state.2 input.2
      match SubgroupCrt57.step state input with
      | none => (none, head)
      | some next =>
          let tail := foldCore rest next
          (tail.1, head + tail.2)

theorem fold_core_value (inputs : List SubgroupCrt57.Congruence)
    (state : SubgroupCrt57.State) :
    (foldCore inputs state).1 = SubgroupCrt57.fold inputs state := by
  induction inputs generalizing state with
  | nil => rfl
  | cons input rest ih =>
      rw [foldCore, SubgroupCrt57.fold]
      cases result : SubgroupCrt57.step state input with
      | none => rfl
      | some next => exact ih next


def runCore (inputs : List SubgroupCrt57.Congruence) :
    Prod (Option SubgroupCrt57.State) Nat :=
  if inputs = [] then (none, 0) else foldCore inputs (0, 1)

theorem run_core_value (inputs : List SubgroupCrt57.Congruence) :
    (runCore inputs).1 = SubgroupCrt57.run inputs := by
  by_cases empty : inputs = []
  case pos =>
    subst inputs
    rfl
  case neg =>
    simp only [runCore, SubgroupCrt57.run, ite_eq_right empty]
    exact fold_core_value inputs (0, 1)

theorem fold_core_work_le (inputs : List SubgroupCrt57.Congruence)
    (state : SubgroupCrt57.State) (period : Nat)
    (canonical : SubgroupCrt57.Canonical state)
    (periodPositive : 0 < period)
    (stateDvd : Dvd.dvd state.2 period)
    (periodBound : period < 2 ^ 128)
    (valid : forall input, input ∈ inputs ->
      0 < input.2 ∧ Dvd.dvd input.2 period) :
    (foldCore inputs state).2 <= inputs.length * 119423176 := by
  induction inputs generalizing state with
  | nil => rfl
  | cons input rest ih =>
      have headValid := valid input (by simp)
      have tailValid : forall value, value ∈ rest ->
          0 < value.2 ∧ Dvd.dvd value.2 period := by
        intro value member
        exact valid value (by simp [member])
      have mBound : state.2 < 2 ^ 128 :=
        (Nat.le_of_dvd periodPositive stateDvd).trans_lt periodBound
      have nBound : input.2 < 2 ^ 128 :=
        (Nat.le_of_dvd periodPositive headValid.2).trans_lt periodBound
      have headWork := core_charge_128_numeric state.2 input.2
        canonical.1 headValid.1 mBound nBound
      by_cases conflict : Ne ((input.1 - state.1) %
          (Nat.gcd state.2 input.2 : Int)) 0
      · have rejected := SubgroupCrt57.step_rejects_conflict
          state.1 input.1 state.2 input.2 conflict
        rw [foldCore, rejected]
        simp only [List.length_cons]
        omega
      · have compatible : (input.1 - state.1) %
            (Nat.gcd state.2 input.2 : Int) = 0 := by
          exact not_ne_iff.mp conflict
        obtain ⟨output, returned, nextCanonical, _, _⟩ :=
          SubgroupCrt57.step_succeeds_of_compatible
            state.1 input.1 state.2 input.2 canonical
            headValid.1 compatible
        have nextDvd : Dvd.dvd (Nat.lcm state.2 input.2) period :=
          Nat.lcm_dvd stateDvd headValid.2
        have tail := ih (output, Nat.lcm state.2 input.2)
          nextCanonical nextDvd tailValid
        rw [foldCore, returned]
        simp only [List.length_cons]
        omega


def recordsFor (exponent : Nat) (factors : List Nat) :
    List SubgroupCrt57.Congruence :=
  factors.map (fun factor => ((exponent % factor : Nat), factor))

theorem records_core_work_le (exponent period : Nat)
    (factors : List Nat) (periodPositive : 0 < period)
    (periodBound : period < 2 ^ 128)
    (valid : forall factor, factor ∈ factors ->
      0 < factor ∧ Dvd.dvd factor period) :
    (foldCore (recordsFor exponent factors)
      (0, 1)).2 <= factors.length * 119423176 := by
  have initial : SubgroupCrt57.Canonical (0, 1) := by decide
  have inputValid : forall input,
      input ∈ recordsFor exponent factors ->
      0 < input.2 ∧ Dvd.dvd input.2 period := by
    intro input member
    unfold recordsFor at member
    obtain ⟨factor, inside, same⟩ := List.mem_map.mp member
    subst input
    exact valid factor inside
  have work := fold_core_work_le
    (recordsFor exponent factors)
    (0, 1) period initial periodPositive (one_dvd period)
    periodBound inputValid
  simpa only [recordsFor,
    List.length_map] using work


theorem two_record_core_work_le
    (first second : SubgroupCrt57.Congruence)
    (firstPositive : 0 < first.2) (secondPositive : 0 < second.2)
    (firstBound : first.2 < 2 ^ 128)
    (secondBound : second.2 < 2 ^ 128) :
    (foldCore [first, second] (0, 1)).2 <= 238846352 := by
  have initial : SubgroupCrt57.Canonical (0, 1) := by decide
  have compatible : (first.1 - 0) %
      (Nat.gcd 1 first.2 : Int) = 0 := by simp
  obtain ⟨output, returned, _, _, _⟩ :=
    SubgroupCrt57.step_succeeds_of_compatible
      0 first.1 1 first.2 initial firstPositive compatible
  have periodEq : Nat.lcm 1 first.2 = first.2 := by simp
  rw [periodEq] at returned
  have firstWork := core_charge_128_numeric 1 first.2
    (by decide) firstPositive (by norm_num) firstBound
  have secondWork := core_charge_128_numeric first.2 second.2
    firstPositive secondPositive firstBound secondBound
  rw [foldCore, returned]
  cases secondStep : SubgroupCrt57.step (output, first.2) second with
  | none =>
      simp only [foldCore, secondStep]
      omega
  | some next =>
      simp only [foldCore, secondStep]
      omega

end Cryptopals.RSA61CrtEuclidCoreWork
