import SubgroupArithmetic57
import Mathlib.Data.Int.ModEq
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! Source generalized CRT, with the actual manual gcd and inverse.
States store the least nonnegative residue and a positive natural period. -/
namespace Cryptopals.SubgroupCrt57

open SubgroupArithmetic57

abbrev State := Int × Nat
abbrev Congruence := Int × Nat

def step (state : State) (input : Congruence) : Option State :=
  if input.2 = 0 then none else
    let common := gcdLoop state.2 input.2
    let difference := input.1 - state.1
    if difference % (common : Int) ≠ 0 then none else
      let reduced := input.2 / common
      if reduced = 1 then some state else do
        let inv ← inverse (state.2 / common) reduced
        let shift := ((difference / (common : Int)) * inv) % (reduced : Int)
        let period := state.2 * reduced
        some ((state.1 + (state.2 : Int) * shift) % (period : Int), period)

abbrev Canonical (state : State) : Prop :=
  0 < state.2 ∧ 0 ≤ state.1 ∧ state.1 < (state.2 : Int)

theorem reduced_period_eq_lcm (m n : Nat) : m * (n / m.gcd n) = m.lcm n := by
  rw [← Nat.mul_div_assoc m (Nat.gcd_dvd_right m n), Nat.lcm_eq_mul_div]

theorem compatibility_of_actual (actual x residue : Int) (m n : Nat)
    (oldCorrect : actual ≡ x [ZMOD (m : Int)])
    (newCorrect : actual ≡ residue [ZMOD (n : Int)]) :
    (residue - x) % (m.gcd n : Int) = 0 := by
  have left : (m.gcd n : Int) ∣ (m : Int) := by exact_mod_cast Nat.gcd_dvd_left m n
  have right : (m.gcd n : Int) ∣ (n : Int) := by exact_mod_cast Nat.gcd_dvd_right m n
  have agreement := (oldCorrect.of_dvd left).symm.trans (newCorrect.of_dvd right)
  exact Int.emod_eq_zero_of_dvd (Int.modEq_iff_dvd.mp agreement)

def updated (x residue : Int) (m n : Nat) (inv : Int) : Int :=
  let common := m.gcd n
  let reduced := n / common
  (x + (m : Int) * ((((residue - x) / (common : Int)) * inv) % (reduced : Int))) %
    (m * reduced : Nat)

theorem updated_congruences (x residue : Int) (m n : Nat) (inv : Int)
    (compatible : (residue - x) % (m.gcd n : Int) = 0)
    (inverseLaw : (m / m.gcd n : Nat) * inv ≡ 1 [ZMOD (n / m.gcd n : Nat)]) :
    updated x residue m n inv ≡ x [ZMOD (m : Int)] ∧
      updated x residue m n inv ≡ residue [ZMOD (n : Int)] := by
  let common := m.gcd n
  let a := m / common
  let b := n / common
  let q := (residue - x) / (common : Int)
  let shift := (q * inv) % (b : Int)
  have first : (common : Int) * (a : Int) = m := by
    exact_mod_cast (Nat.mul_comm common a).trans (Nat.div_mul_cancel (Nat.gcd_dvd_left m n))
  have second : (common : Int) * (b : Int) = n := by
    exact_mod_cast (Nat.mul_comm common b).trans (Nat.div_mul_cancel (Nat.gcd_dvd_right m n))
  have difference : (common : Int) * q = residue - x := by
    rw [mul_comm]
    exact Int.ediv_mul_cancel (Int.dvd_of_emod_eq_zero compatible)
  have shiftLaw : (a : Int) * shift ≡ q [ZMOD (b : Int)] := by
    calc
      (a : Int) * shift ≡ a * (q * inv) [ZMOD (b : Int)] :=
        (Int.mod_modEq (q * inv) b).mul_left a
      _ = q * ((a : Int) * inv) := by ring
      _ ≡ q * 1 [ZMOD (b : Int)] := inverseLaw.mul_left q
      _ = q := by ring
  have multiplied := shiftLaw.mul_left' (c := (common : Int))
  have newPart : (m : Int) * shift ≡ residue - x [ZMOD (n : Int)] := by
    simpa only [← mul_assoc, first, second, difference] using multiplied
  have sumNew : x + (m : Int) * shift ≡ residue [ZMOD (n : Int)] := by
    convert newPart.add_left x using 1
    ring
  have sumOld : x + (m : Int) * shift ≡ x [ZMOD (m : Int)] := by
    change (x + (m : Int) * shift) % (m : Int) = x % (m : Int)
    simp [Int.add_emod]
  have oldDivides : (m : Int) ∣ (m * b : Nat) := by
    exact_mod_cast Nat.dvd_mul_right m b
  have newDivides : (n : Int) ∣ (m * b : Nat) := by
    rw [Nat.cast_mul, ← first, ← second]
    exact ⟨a, by ring⟩
  have reduction := Int.mod_modEq (x + (m : Int) * shift) (m * b : Nat)
  exact ⟨(reduction.of_dvd oldDivides).trans sumOld,
    (reduction.of_dvd newDivides).trans sumNew⟩

theorem step_succeeds_of_compatible (x residue : Int) (m n : Nat)
    (canonical : Canonical (x, m)) (positive : 0 < n)
    (compatible : (residue - x) % (m.gcd n : Int) = 0) :
    ∃ output : Int, step (x, m) (residue, n) = some (output, m.lcm n) ∧
      Canonical (output, m.lcm n) ∧
      output ≡ x [ZMOD (m : Int)] ∧ output ≡ residue [ZMOD (n : Int)] := by
  have gcdPositive : 0 < m.gcd n := Nat.gcd_pos_of_pos_left n canonical.1
  have reducedPositive : 0 < n / m.gcd n := Nat.div_gcd_pos_of_pos_right m positive
  by_cases redundant : n / m.gcd n = 1
  · have nEq : n = m.gcd n := by
      have := Nat.div_mul_cancel (Nat.gcd_dvd_right m n)
      rw [redundant, one_mul] at this
      exact this.symm
    have divides : n ∣ m := by rw [nEq]; exact Nat.gcd_dvd_left m n
    have periodEq : m.lcm n = m := Nat.lcm_eq_left divides
    refine ⟨x, ?_, ?_, Int.ModEq.refl x, ?_⟩
    · simp only [step, positive.ne', ite_false, gcd_loop_correct,
        compatible, ne_eq, not_true_eq_false, redundant, ite_true, periodEq]
    · simpa only [periodEq] using canonical
    · apply Int.modEq_iff_dvd.mpr
      exact Int.dvd_of_emod_eq_zero (by simpa only [← nEq] using compatible)
  · have reducedLarge : 1 < n / m.gcd n := by omega
    obtain ⟨inv, returned, law⟩ := inverse_correct (m / m.gcd n) (n / m.gcd n)
      reducedLarge (Nat.coprime_div_gcd_div_gcd gcdPositive)
    have lawInt : (m / m.gcd n : Nat) * inv ≡ 1 [ZMOD (n / m.gcd n : Nat)] := by
      apply (ZMod.intCast_eq_intCast_iff _ _ (n / m.gcd n)).mp
      simpa only [Int.cast_mul, Int.cast_natCast, Int.cast_one] using law
    have periods := reduced_period_eq_lcm m n
    have bounds : Canonical (updated x residue m n inv, m.lcm n) := by
      have pos : 0 < (m.lcm n : Int) := by exact_mod_cast Nat.lcm_pos canonical.1 positive
      refine ⟨Nat.lcm_pos canonical.1 positive, ?_, ?_⟩
      · simpa only [updated, periods] using Int.emod_nonneg
          (x + (m : Int) * ((((residue - x) / (m.gcd n : Int)) * inv) % (n / m.gcd n : Nat))) pos.ne'
      · simpa only [updated, periods] using Int.emod_lt_of_pos
          (x + (m : Int) * ((((residue - x) / (m.gcd n : Int)) * inv) % (n / m.gcd n : Nat))) pos
    refine ⟨updated x residue m n inv, ?_, bounds, updated_congruences x residue m n inv compatible lawInt⟩
    simp [step, positive.ne', gcd_loop_correct, compatible, redundant, returned,
      updated, periods]

theorem step_rejects_conflict (x residue : Int) (m n : Nat)
    (conflict : (residue - x) % (m.gcd n : Int) ≠ 0) :
    step (x, m) (residue, n) = none := by
  simp [step, gcd_loop_correct, conflict]

theorem step_recovers_actual (actual x residue : Int) (m n : Nat)
    (canonical : Canonical (x, m)) (positive : 0 < n)
    (oldCorrect : actual ≡ x [ZMOD (m : Int)])
    (newCorrect : actual ≡ residue [ZMOD (n : Int)]) :
    step (x, m) (residue, n) = some (actual % (m.lcm n : Int), m.lcm n) := by
  obtain ⟨output, returned, bounds, oldMatch, newMatch⟩ :=
    step_succeeds_of_compatible x residue m n canonical positive
      (compatibility_of_actual actual x residue m n oldCorrect newCorrect)
  have agreed := Int.modEq_and_modEq_iff_modEq_lcm.mp
    ⟨oldCorrect.trans oldMatch.symm, newCorrect.trans newMatch.symm⟩
  simp only [Int.lcm_natCast_natCast] at agreed
  change actual % (m.lcm n : Int) = output % (m.lcm n : Int) at agreed
  rw [Int.emod_eq_of_lt bounds.2.1 bounds.2.2] at agreed
  rw [returned, agreed]

theorem step_none_iff_conflict (x residue : Int) (m n : Nat)
    (canonical : Canonical (x, m)) (positive : 0 < n) :
    step (x, m) (residue, n) = none ↔ (residue - x) % (m.gcd n : Int) ≠ 0 := by
  constructor
  · intro absent compatible
    obtain ⟨output, returned, _⟩ :=
      step_succeeds_of_compatible x residue m n canonical positive compatible
    rw [absent] at returned
    cases returned
  · exact step_rejects_conflict x residue m n

def normalizedTmod (value modulus : Int) : Int :=
  let remainder := value.tmod modulus
  if remainder < 0 then remainder + modulus else remainder

theorem normalized_tmod_eq_emod (value modulus : Int) (positive : 0 < modulus) :
    normalizedTmod value modulus = value % modulus := by
  unfold normalizedTmod
  rw [Int.tmod_eq_emod]
  by_cases regular : 0 ≤ value ∨ modulus ∣ value
  · rw [ite_eq_left regular]
    simp only [Int.natCast_zero, sub_zero]
    exact ite_eq_right (not_lt.mpr (Int.emod_nonneg _ positive.ne'))
  · rw [ite_eq_right regular]
    have absolute : (modulus.natAbs : Int) = modulus := by
      simp only [Int.natCast_natAbs, abs_of_pos positive]
    rw [absolute]
    have negative : value % modulus - modulus < 0 := by
      have := Int.emod_lt_of_pos value positive
      omega
    rw [ite_eq_left negative]
    omega

theorem remainder_zero_agrees (value modulus : Int) :
    value.tmod modulus = 0 ↔ value % modulus = 0 :=
  Int.dvd_iff_tmod_eq_zero.symm.trans Int.dvd_iff_emod_eq_zero

theorem compatible_signed_quotient (value modulus : Int)
    (compatible : value % modulus = 0) : value.tdiv modulus = value / modulus :=
  Int.tdiv_eq_ediv_of_dvd (Int.dvd_of_emod_eq_zero compatible)

def signedStep (state : State) (residue modulus : Int) : Option State :=
  if 0 < modulus then step state (residue, modulus.toNat) else none

theorem signed_step_rejects_nonpositive (state : State) (residue modulus : Int)
    (nonpositive : modulus ≤ 0) : signedStep state residue modulus = none := by
  simp [signedStep, not_lt.mpr nonpositive]

def fold : List Congruence → State → Option State
  | [], state => some state
  | input :: rest, state => do
      let next ← step state input
      fold rest next

def periodFrom : List Congruence → Nat → Nat
  | [], period => period
  | input :: rest, period => periodFrom rest (period.lcm input.2)

def Consistent (actual : Int) (inputs : List Congruence) : Prop :=
  ∀ input ∈ inputs, 0 < input.2 ∧ actual ≡ input.1 [ZMOD (input.2 : Int)]

theorem period_positive (inputs : List Congruence) (initial : Nat)
    (positive : 0 < initial) (moduliPositive : ∀ input ∈ inputs, 0 < input.2) :
    0 < periodFrom inputs initial := by
  induction inputs generalizing initial with
  | nil => exact positive
  | cons input rest ih =>
      exact ih (initial.lcm input.2)
        (Nat.lcm_pos positive (moduliPositive input (by simp)))
        (fun value member => moduliPositive value (by simp [member]))

theorem canonical_remainder (actual : Int) (period : Nat) (positive : 0 < period) :
    Canonical (actual % (period : Int), period) := by
  have integerPositive : 0 < (period : Int) := by exact_mod_cast positive
  exact ⟨positive, Int.emod_nonneg _ integerPositive.ne',
    Int.emod_lt_of_pos _ integerPositive⟩

theorem fold_recovers_actual (actual : Int) (inputs : List Congruence) (x : Int) (m : Nat)
    (canonical : Canonical (x, m)) (oldCorrect : actual ≡ x [ZMOD (m : Int)])
    (consistent : Consistent actual inputs) :
    fold inputs (x, m) = some (actual % (periodFrom inputs m : Int), periodFrom inputs m) := by
  induction inputs generalizing x m with
  | nil =>
      have same : actual % (m : Int) = x := by
        rw [oldCorrect.eq, Int.emod_eq_of_lt canonical.2.1 canonical.2.2]
      simp only [fold, periodFrom, same]
  | cons input rest ih =>
      have valid := consistent input (by simp)
      have next := step_recovers_actual actual x input.1 m input.2 canonical valid.1 oldCorrect valid.2
      rw [fold, next]
      change fold rest (actual % (m.lcm input.2 : Int), m.lcm input.2) =
        some (actual % (periodFrom rest (m.lcm input.2) : Int), periodFrom rest (m.lcm input.2))
      exact ih _ _ (canonical_remainder actual _ (Nat.lcm_pos canonical.1 valid.1))
        (Int.mod_modEq actual _).symm
        (fun value member => consistent value (by simp [member]))

def run (inputs : List Congruence) : Option State :=
  if inputs = [] then none else fold inputs (0, 1)

theorem run_empty : run [] = none := by simp [run]

theorem run_recovers_actual (actual : Int) (inputs : List Congruence)
    (nonempty : inputs ≠ []) (consistent : Consistent actual inputs) :
    run inputs = some (actual % (periodFrom inputs 1 : Int), periodFrom inputs 1) := by
  rw [run, ite_eq_right nonempty]
  exact fold_recovers_actual actual inputs 0 1 (by decide) (by simp [Int.ModEq]) consistent

theorem period_of_mapped_records (orders : List Nat) (values : Nat → Int) (initial : Nat) :
    periodFrom (orders.map (fun order => (values order, order))) initial =
      orders.foldl Nat.lcm initial := by
  induction orders generalizing initial with
  | nil => rfl
  | cons order rest ih =>
      simpa only [List.map_cons, periodFrom, List.foldl_cons] using ih (initial.lcm order)

end Cryptopals.SubgroupCrt57
