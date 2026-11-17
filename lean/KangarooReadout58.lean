import ConfinementPlan58
import SubgroupReadoutWork57
import CompleteIntervalWalk
import ConfiguredSearchCounts

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KangarooReadout58

variable {G Tag : Type} [CommGroup G] [DecidableEq G] [DecidableEq Tag]

/-- Both alternatives use the proved manual square root and computed capacity. -/
def fallback (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if split then ConfiguredGroupSearch.csharp hash base target upper
  else ConfiguredGroupSearch.python hash base target upper

def fallbackCount (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    BoundedWalkCounts.Count :=
  if split then ConfiguredSearchCounts.splitCount hash base target upper
  else ConfiguredSearchCounts.arrayCount hash base target upper

theorem fallback_count_result (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    (fallbackCount split hash base target upper).answer = fallback split hash base target upper := by
  cases split
  · exact ConfiguredSearchCounts.array_result hash base target upper
  · exact ConfiguredSearchCounts.split_result hash base target upper

theorem fallback_exact (split : Bool) (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    fallback split hash base target upper = some exponent := by
  cases split
  · exact ConfiguredGroupSearch.python_exact hash base target upper exponent within equation orderBound
  · exact ConfiguredGroupSearch.csharp_exact hash base target upper exponent within equation orderBound

theorem fallback_probe_bound (split : Bool) (hash : G → Nat) (base target : G) (upper : Nat) :
    (fallbackCount split hash base target upper).probes < 8 * (Nat.sqrt upper + 1) ^ 2 := by
  have worst := ConfiguredSearchCounts.source_worst_case upper
  cases split
  · exact (ConfiguredSearchCounts.array_probe_bound hash base target upper).trans_lt worst
  · exact (ConfiguredSearchCounts.split_probe_bound hash base target upper).trans_lt worst

/-- A real tame/wild walk followed, on exhaustion, by complete shifted BSGS. -/
def interval (split : Bool) (hash : G → Nat) (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) : Option Nat :=
  if lower ≤ upper then
    match (CompleteIntervalWalk.trial base target jump lower upper tameFuel wildFuel).1 with
    | some value => some value
    | none => (fallback split hash base (target / base ^ lower) (upper - lower)).map (lower + ·)
  else none

/-- Work is (walk updates, examined hash-table slots), including terminal probes. -/
def intervalWork (split : Bool) (hash : G → Nat) (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) : Nat × Nat :=
  if lower ≤ upper then
    let fast := CompleteIntervalWalk.trial base target jump lower upper tameFuel wildFuel
    match fast.1 with
    | some _ => (fast.2, 0)
    | none => (fast.2, (fallbackCount split hash base (target / base ^ lower) (upper - lower)).probes)
  else (0, 0)

theorem interval_complete (split : Bool) (hash : G → Nat) (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel exponent : Nat)
    (bounds : lower ≤ exponent ∧ exponent ≤ upper) (equation : target = base ^ exponent)
    (orderBound : upper - lower < orderOf base) :
    interval split hash base target jump lower upper tameFuel wildFuel = some exponent := by
  have ordered := bounds.1.trans bounds.2
  cases fast : (CompleteIntervalWalk.trial base target jump lower upper tameFuel wildFuel).1 with
  | some value =>
      have checked := CompleteIntervalWalk.trial_sound base target jump lower upper tameFuel wildFuel value fast
      have same := CompleteIntervalWalk.interval_power_unique base target lower upper value exponent
        ⟨checked.1, checked.2.1⟩ bounds orderBound checked.2.2 equation.symm
      simp only [interval, ordered, ite_true, fast, same]
  | none =>
      have shifted : target / base ^ lower = base ^ (exponent - lower) := by
        have splitPower : base ^ exponent = base ^ lower * base ^ (exponent - lower) := by
          rw [← pow_add, Nat.add_sub_of_le bounds.1]
        rw [equation, splitPower]
        exact mul_div_cancel_left _ _
      have found := fallback_exact split hash base (target / base ^ lower) (upper - lower) (exponent - lower)
        (Nat.sub_le_sub_right bounds.2 lower) shifted orderBound
      simp only [interval, ordered, ite_true, fast, found, Option.map_some,
        Nat.add_sub_of_le bounds.1]

theorem interval_work_bound (split : Bool) (hash : G → Nat) (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) :
    (intervalWork split hash base target jump lower upper tameFuel wildFuel).1 ≤ tameFuel + wildFuel ∧
    (intervalWork split hash base target jump lower upper tameFuel wildFuel).2 < 8 * (Nat.sqrt (upper - lower) + 1) ^ 2 := by
  have walk := CompleteIntervalWalk.trial_cost_le base target jump lower upper tameFuel wildFuel
  have probes := fallback_probe_bound split hash base (target / base ^ lower) (upper - lower)
  have positive : 0 < 8 * (Nat.sqrt (upper - lower) + 1) ^ 2 := by positivity
  unfold intervalWork
  split_ifs
  · cases fast : (CompleteIntervalWalk.trial base target jump lower upper tameFuel wildFuel).1 <;>
      simp only [fast] <;> exact ⟨walk, by first | exact probes | exact positive⟩
  · exact ⟨Nat.zero_le _, positive⟩

theorem inclusive_endpoints (split : Bool) (hash : G → Nat) (base : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) (ordered : lower ≤ upper)
    (orderBound : upper - lower < orderOf base) :
    interval split hash base (base ^ lower) jump lower upper tameFuel wildFuel = some lower ∧
    interval split hash base (base ^ upper) jump lower upper tameFuel wildFuel = some upper := by
  exact ⟨interval_complete split hash base _ jump lower upper tameFuel wildFuel lower
      ⟨le_rfl, ordered⟩ rfl orderBound,
    interval_complete split hash base _ jump lower upper tameFuel wildFuel upper
      ⟨ordered, le_rfl⟩ rfl orderBound⟩

theorem manual_variants_agree (leftHash rightHash : G → Nat) (base target : G) (jump : G → Nat)
    (lower upper tameFuel wildFuel : Nat) :
    interval false leftHash base target jump lower upper tameFuel wildFuel =
      interval true rightHash base target jump lower upper tameFuel wildFuel := by
  unfold interval
  split_ifs
  · cases fast : (CompleteIntervalWalk.trial base target jump lower upper tameFuel wildFuel).1
    · simp only [fallback, Bool.false_eq_true, ite_false, ite_true]
      rw [ConfiguredGroupSearch.variants_agree leftHash rightHash]
    · rfl
  · rfl

/-- Generic finalization keeps large public constants out of proof reduction. -/
def finishAt (split : Bool) (hash : G → Nat) (base publicElement : G) (jump : G → Nat)
    (modulus bound tameFuel wildFuel : Nat) (state : SubgroupCrt57.State) : Option Nat := do
  if state.2 = modulus ∧ 0 ≤ state.1 ∧ state.1.toNat < state.2 then
    let r := state.1.toNat
    let quotient ← interval split hash (base ^ modulus)
      (publicElement / base ^ r) jump 0 ((bound - 1 - r) / modulus) tameFuel wildFuel
    let answer := r + quotient * modulus
    if answer < bound ∧ base ^ answer = publicElement then some answer else none
  else none

theorem finish_at_complete (split : Bool) (hash : G → Nat) (base publicElement : G) (jump : G → Nat)
    (modulus bound tameFuel wildFuel secret : Nat) (positive : 0 < modulus) (within : secret < bound)
    (publicValue : publicElement = base ^ secret)
    (orderBound : (bound - 1 - secret % modulus) / modulus < orderOf (base ^ modulus)) :
    finishAt split hash base publicElement jump modulus bound tameFuel wildFuel
      (((secret % modulus : Nat) : Int), modulus) = some secret := by
  have decomposition := Kangaroo.quotient_reconstruction secret modulus
  have targetValue : publicElement / base ^ (secret % modulus) = (base ^ modulus) ^ (secret / modulus) := by
    have splitPower : base ^ secret = base ^ (secret % modulus) * (base ^ modulus) ^ (secret / modulus) := by
      calc
        _ = base ^ (secret % modulus + secret / modulus * modulus) := congrArg (fun n => base ^ n) decomposition.symm
        _ = _ := by rw [pow_add, ← pow_mul, Nat.mul_comm (secret / modulus) modulus]
    rw [publicValue, splitPower]
    exact mul_div_cancel_left _ _
  have quotient := interval_complete split hash (base ^ modulus)
    (publicElement / base ^ (secret % modulus)) jump 0 ((bound - 1 - secret % modulus) / modulus)
    tameFuel wildFuel (secret / modulus)
    ⟨Nat.zero_le _, Kangaroo.quotient_within_host_interval secret bound modulus positive within⟩
    targetValue (by simpa only [Nat.sub_zero] using orderBound)
  unfold finishAt
  change (if modulus = modulus ∧ 0 ≤ ((secret % modulus : Nat) : Int) ∧ secret % modulus < modulus
    then _ else none) = _
  rw [ite_eq_left ⟨rfl, Int.natCast_nonneg _, Nat.mod_lt secret positive⟩]
  change (interval split hash (base ^ modulus) (publicElement / base ^ (secret % modulus)) jump 0
    ((bound - 1 - secret % modulus) / modulus) tameFuel wildFuel).bind _ = _
  rw [quotient]
  change (if secret % modulus + secret / modulus * modulus < bound ∧
    base ^ (secret % modulus + secret / modulus * modulus) = publicElement
    then some (secret % modulus + secret / modulus * modulus) else none) = _
  rw [decomposition]
  simp [within, publicValue]

open Kangaroo
abbrev Group := (ZMod fieldModulus)ˣ

/-- Observations enter the incremental scans and the manual generalized CRT. -/
def residue (tag : Nat → Group → Tag) (observed : Nat → Tag) : Option SubgroupCrt57.State := do
  let records ← (SubgroupReadout57.collect Confinement58.hostBase tag observed ConfinementPlan58.factorPlan).1
  SubgroupCrt57.run records

theorem residue_recovers (tag : Nat → Group → Tag) (observed : Nat → Tag) (secret : Nat)
    (honest : ∀ order ∈ ConfinementPlan58.factorPlan, observed order = tag order (Confinement58.hostBase order ^ secret))
    (separated : ∀ order ∈ ConfinementPlan58.factorPlan, ∀ guess < order, guess ≠ secret % order →
      tag order (Confinement58.hostBase order ^ guess) ≠ observed order) :
    residue tag observed = some (((secret % confinementModulus : Nat) : Int), confinementModulus) := by
  have positive : ∀ order ∈ ConfinementPlan58.factorPlan, 0 < order := by
    intro order member
    exact Nat.pos_of_ne_zero (Confinement58.factors_nonzero order (by simpa only [ConfinementPlan58.official_factor_plan] using member))
  have collected := SubgroupReadout57.collection_recovers Confinement58.hostBase tag observed
    ConfinementPlan58.factorPlan secret positive ConfinementPlan58.computed_base_order honest separated
  have nonemptyOrders : ConfinementPlan58.factorPlan ≠ [] := by
    rw [ConfinementPlan58.official_factor_plan]
    decide
  have nonemptyRecords : SubgroupReadout57.records secret ConfinementPlan58.factorPlan ≠ [] := by
    simpa [SubgroupReadout57.records] using nonemptyOrders
  have assembled := SubgroupCrt57.run_recovers_actual (secret : Int)
    (SubgroupReadout57.records secret ConfinementPlan58.factorPlan)
    nonemptyRecords
    (SubgroupReadout57.records_consistent _ secret positive)
  have period := SubgroupCrt57.period_of_mapped_records ConfinementPlan58.factorPlan
    (fun order => ((secret % order : Nat) : Int)) 1
  change SubgroupCrt57.periodFrom (SubgroupReadout57.records secret ConfinementPlan58.factorPlan) 1 = _ at period
  rw [ConfinementPlan58.official_plan_counts.2.2] at period
  rw [period] at assembled
  rw [residue, collected]
  change SubgroupCrt57.run (SubgroupReadout57.records secret ConfinementPlan58.factorPlan) = _
  simpa only [Int.natCast_emod] using assembled

/-- Finalization at the computed CRT state; no private scalar is an input. -/
def finish (split : Bool) (hash : Group → Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel : Nat) (state : SubgroupCrt57.State) : Option Nat :=
  finishAt split hash generatorUnit publicElement jump confinementModulus subgroupOrder tameFuel wildFuel state

/-- The secret is a theorem parameter only: the client takes public inputs. -/
def client (split : Bool) (hash : Group → Nat) (tag : Nat → Group → Tag) (observed : Nat → Tag)
    (publicElement : Group) (jump : Group → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  (residue tag observed).bind (finish split hash publicElement jump tameFuel wildFuel)

theorem finish_complete (split : Bool) (hash : Group → Nat) (publicElement : Group) (jump : Group → Nat)
    (tameFuel wildFuel secret : Nat) (within : secret < subgroupOrder)
    (publicValue : publicElement = generatorUnit ^ secret) :
    finish split hash publicElement jump tameFuel wildFuel
      (((secret % confinementModulus : Nat) : Int), confinementModulus) = some secret := by
  exact finish_at_complete split hash generatorUnit publicElement jump confinementModulus subgroupOrder
    tameFuel wildFuel secret (by decide) within publicValue (quotient_upper_below_reduced_order _)

theorem client_complete (split : Bool) (hash : Group → Nat) (tag : Nat → Group → Tag)
    (observed : Nat → Tag) (publicElement : Group) (jump : Group → Nat) (tameFuel wildFuel secret : Nat)
    (within : secret < subgroupOrder) (publicValue : publicElement = generatorUnit ^ secret)
    (honest : ∀ order ∈ ConfinementPlan58.factorPlan, observed order = tag order (Confinement58.hostBase order ^ secret))
    (separated : ∀ order ∈ ConfinementPlan58.factorPlan, ∀ guess < order, guess ≠ secret % order →
      tag order (Confinement58.hostBase order ^ guess) ≠ observed order) :
    client split hash tag observed publicElement jump tameFuel wildFuel = some secret := by
  rw [client, residue_recovers tag observed secret honest separated]
  exact finish_complete split hash publicElement jump tameFuel wildFuel secret within publicValue

theorem collection_and_crt_work (tag : Nat → Group → Tag) (observed : Nat → Tag) (secret : Nat) :
    (SubgroupReadout57.collect Confinement58.hostBase tag observed ConfinementPlan58.factorPlan).2 ≤ 174198 ∧
    (SubgroupReadoutWork57.countedFold (SubgroupReadout57.records secret ConfinementPlan58.factorPlan) (0, 1)).2 ≤ 7 := by
  constructor
  · exact (SubgroupReadout57.collection_work _ tag observed _).trans_eq ConfinementPlan58.official_plan_counts.2.1
  · have cost := SubgroupReadoutWork57.fold_work (SubgroupReadout57.records secret ConfinementPlan58.factorPlan) (0, 1)
    simpa only [SubgroupReadout57.records, List.length_map, ConfinementPlan58.official_plan_counts.1] using cost

theorem published_intervals_complete (split : Bool) (hash : Group → Nat) (jump : Group → Nat)
    (small large : Nat) (smallWithin : small ≤ 2 ^ 20) (largeWithin : large ≤ 2 ^ 40) :
    interval split hash generatorUnit (generatorUnit ^ small) jump 0 (2 ^ 20) 72 288 = some small ∧
    interval split hash generatorUnit (generatorUnit ^ large) jump 0 (2 ^ 40) 1458888 5835552 = some large := by
  constructor
  · exact interval_complete split hash _ _ jump _ _ _ _ small ⟨Nat.zero_le _, smallWithin⟩ rfl
      (by rw [Nat.sub_zero, published_generator_exact_order]; decide)
  · exact interval_complete split hash _ _ jump _ _ _ _ large ⟨Nat.zero_le _, largeWithin⟩ rfl
      (by rw [Nat.sub_zero, published_generator_exact_order]; decide)

theorem published_interval_work (split : Bool) (hash : Group → Nat) (target : Group) (jump : Group → Nat) :
    (intervalWork split hash generatorUnit target jump 0 (2 ^ 20) 72 288).1 ≤ 360 ∧
    (intervalWork split hash generatorUnit target jump 0 (2 ^ 20) 72 288).2 < 8405000 ∧
    (intervalWork split hash generatorUnit target jump 0 (2 ^ 40) 1458888 5835552).1 ≤ 7294440 ∧
    (intervalWork split hash generatorUnit target jump 0 (2 ^ 40) 1458888 5835552).2 < 8796109799432 := by
  have small := interval_work_bound split hash generatorUnit target jump 0 (2 ^ 20) 72 288
  have large := interval_work_bound split hash generatorUnit target jump 0 (2 ^ 40) 1458888 5835552
  have smallWidth : Nat.sqrt (2 ^ 20) + 1 = 1025 := by decide +kernel
  simp only [Nat.sub_zero, smallWidth, official_large_bsgs_width] at small large
  exact ⟨small.1, small.2, large.1, large.2⟩

theorem confinement_interval_work (split : Bool) (hash : Group → Nat) (target : Group) (jump : Group → Nat) (r : Nat) :
    (intervalWork split hash (generatorUnit ^ confinementModulus) target jump 0
      ((subgroupOrder - 1 - r) / confinementModulus) 1458888 5835552).1 ≤ 7294440 ∧
    (intervalWork split hash (generatorUnit ^ confinementModulus) target jump 0
      ((subgroupOrder - 1 - r) / confinementModulus) 1458888 5835552).2 < 5982465024648 := by
  have cost := interval_work_bound split hash (generatorUnit ^ confinementModulus) target jump 0
    ((subgroupOrder - 1 - r) / confinementModulus) 1458888 5835552
  have width := published_quotient_width_bound r
  change Nat.sqrt ((subgroupOrder - 1 - r) / confinementModulus) + 1 ≤ 864759 at width
  simp only [Nat.sub_zero] at cost
  refine ⟨cost.1, cost.2.trans_le ?_⟩
  exact Nat.mul_le_mul_left 8 (Nat.pow_le_pow_left width 2)

end Cryptopals.KangarooReadout58
