import SubgroupSource57
import SubgroupPlan57
import SubgroupCrt57

set_option autoImplicit false

/-! The actual computed seeds, natural modular scan, manual CRT and final
public-key guard. The secret is the oracle's experiment parameter. -/
namespace Cryptopals.SubgroupHost57

open SubgroupConfinement

abbrev P := fieldModulus
abbrev Q := baseOrder
abbrev Carrier := (ZMod P)ˣ

instance : NeZero P := ⟨by decide⟩

theorem field_large : 1 < P := by decide

abbrev unitTag {Tag : Type*} (tag : Nat → Tag) (value : Carrier) : Tag :=
  tag (value : ZMod P).val

def scanNaturalFrom {Tag : Type*} [DecidableEq Tag]
    (base : Nat) (tag : Nat → Tag) (expected : Tag) : Nat → Nat → Nat → Option Nat × Nat
  | 0, _, _ => (none, 0)
  | fuel + 1, index, shared =>
      if tag shared = expected then (some index, 1)
      else
        let result := scanNaturalFrom base tag expected fuel (index + 1) (shared * base % P)
        (result.1, result.2 + 1)

theorem natural_scan_eq_unit {Tag : Type*} [DecidableEq Tag]
    (base shared : Carrier) (tag : Nat → Tag) (expected : Tag) (fuel index : Nat) :
    scanNaturalFrom (base : ZMod P).val tag expected fuel index (shared : ZMod P).val =
      SubgroupSource57.scanFrom base (unitTag tag) expected fuel index shared := by
  induction fuel generalizing index shared with
  | zero => rfl
  | succ fuel ih =>
      by_cases matched : unitTag tag shared = expected
      · simp only [scanNaturalFrom, SubgroupSource57.scanFrom, unitTag] at matched ⊢
        rw [ite_eq_left matched, ite_eq_left matched]
      · rw [scanNaturalFrom, SubgroupSource57.scanFrom,
          ite_eq_right matched, ite_eq_right matched]
        have next := ih (shared * base) (index + 1)
        rw [SubgroupSource57.unit_value_product] at next
        exact congrArg (fun result : Option Nat × Nat => (result.1, result.2 + 1)) next

theorem certified_base_value (order : Nat) (member : order ∈ factors) :
    ((certifiedHostBase order : Carrier) : ZMod P).val = hostElement order := by
  have casted : ((certifiedHostBase order : Carrier) : ZMod P) = (hostElement order : ZMod P) := by
    simp only [certifiedHostBase, dite_eq_left member]
    rfl
  rw [casted, ZMod.val_natCast, Nat.mod_eq_of_lt]
  exact ModularArithmetic.powMod_bound _ _ _ (Nat.zero_lt_of_lt field_large)

def probe {Tag : Type*} [DecidableEq Tag] (tag : Nat → Tag) (secret order : Nat) : Option Nat := do
  let candidate ← SubgroupPlan57.firstSeed order
  let base := ModularArithmetic.powMod candidate ((P - 1) / order) P
  let expected := tag (ModularArithmetic.powMod base secret P)
  (scanNaturalFrom base tag expected order 0 1).1

theorem probe_eq_unit_scan {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → Tag) (secret order : Nat) (member : order ∈ factors) :
    probe tag secret order =
      (SubgroupSource57.scan (certifiedHostBase order) order (unitTag tag) secret).1 := by
  rw [probe, SubgroupPlan57.first_seed_eq_host order member]
  change (scanNaturalFrom (hostElement order) tag
    (tag (ModularArithmetic.powMod (hostElement order) secret P)) order 0 1).1 = _
  have initial : ((1 : Carrier) : ZMod P).val = 1 := by
    change 1 % P = 1
    exact Nat.mod_eq_of_lt field_large
  have natural := natural_scan_eq_unit (certifiedHostBase order) 1 tag
    (tag (ModularArithmetic.powMod (hostElement order) secret P)) order 0
  rw [initial, certified_base_value order member] at natural
  have expected : tag (ModularArithmetic.powMod (hostElement order) secret P) =
      unitTag tag ((certifiedHostBase order) ^ secret) := by
    rw [unitTag, SubgroupSource57.unit_value_power, certified_base_value order member]
  rw [expected] at natural
  rw [expected]
  exact congrArg Prod.fst natural

def NoFalseMatch {Tag : Type*} (tag : Nat → Tag) (secret : Nat) : Prop :=
  ∀ order ∈ factors, ∀ guess < order, guess ≠ secret % order →
    unitTag tag ((certifiedHostBase order) ^ guess) ≠
      unitTag tag ((certifiedHostBase order) ^ secret)

theorem probe_recovers_residue {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → Tag) (secret order : Nat) (member : order ∈ factors)
    (noFalse : NoFalseMatch tag secret) : probe tag secret order = some (secret % order) := by
  rw [probe_eq_unit_scan tag secret order member]
  exact SubgroupSource57.scan_recovers_no_false_match _ order secret _
    (factor_primes order member).pos (certified_host_order order member) (noFalse order member)

def collect {Tag : Type*} [DecidableEq Tag] (tag : Nat → Tag) (secret : Nat) :
    List Nat → Option (List SubgroupCrt57.Congruence)
  | [] => some []
  | order :: rest => do
      let residue ← probe tag secret order
      let tail ← collect tag secret rest
      some ((residue, order) :: tail)

def trueRecords (secret : Nat) (orders : List Nat) : List SubgroupCrt57.Congruence :=
  orders.map (fun order => ((secret % order : Nat), order))

theorem collect_recovers_records {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → Tag) (secret : Nat) (orders : List Nat)
    (included : ∀ order ∈ orders, order ∈ factors) (noFalse : NoFalseMatch tag secret) :
    collect tag secret orders = some (trueRecords secret orders) := by
  induction orders with
  | nil => rfl
  | cons order rest ih =>
      have member := included order (by simp)
      have first := probe_recovers_residue tag secret order member noFalse
      have tail := ih (fun value found => included value (by simp [found]))
      simp only [collect, first, tail, trueRecords, List.map_cons]
      rfl

theorem true_records_consistent (secret : Nat) :
    SubgroupCrt57.Consistent (secret : Int) (trueRecords secret factors) := by
  intro input member
  unfold trueRecords at member
  obtain ⟨order, member, rfl⟩ := List.mem_map.mp member
  refine ⟨(factor_primes order member).pos, ?_⟩
  simp only [Int.ModEq, ← Int.natCast_emod, Nat.mod_mod]

theorem selected_lcm_is_product : factors.foldl Nat.lcm 1 = factors.prod := by decide

theorem manual_crt_recovers (secret : Nat) (bounded : secret < Q) :
    SubgroupCrt57.run (trueRecords secret factors) = some ((secret : Int), factors.prod) := by
  have nonempty : trueRecords secret factors ≠ [] := by
    intro empty
    have lengths := congrArg List.length empty
    simp only [trueRecords, List.length_map, factors, List.length_cons, List.length_nil] at lengths
    omega
  have returned := SubgroupCrt57.run_recovers_actual (secret : Int)
    (trueRecords secret factors) nonempty (true_records_consistent secret)
  have period : SubgroupCrt57.periodFrom (trueRecords secret factors) 1 = factors.prod := by
    rw [trueRecords, SubgroupCrt57.period_of_mapped_records, selected_lcm_is_product]
  have under : (secret : Int) < (factors.prod : Int) := by
    exact_mod_cast lt_trans bounded product_exceeds_order
  simpa only [period, Int.emod_eq_of_lt (Int.natCast_nonneg secret) under] using returned

def recover {Tag : Type*} [DecidableEq Tag] (tag : Nat → Tag) (generator secret : Nat) : Option Nat :=
  if secret < Q then do
    let records ← collect tag secret SubgroupPlan57.factorPlan
    let result ← SubgroupCrt57.run records
    if 0 ≤ result.1 ∧ result.1 < (Q : Int) ∧
        ModularArithmetic.powMod generator result.1.toNat P =
          ModularArithmetic.powMod generator secret P then
      some result.1.toNat
    else none
  else none

theorem complete_source_recovery {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → Tag) (generator secret : Nat) (bounded : secret < Q)
    (noFalse : NoFalseMatch tag secret) : recover tag generator secret = some secret := by
  have records := collect_recovers_records tag secret factors (fun _ member => member) noFalse
  rw [recover, ite_eq_left bounded, SubgroupPlan57.official_factor_plan, records]
  change (SubgroupCrt57.run (trueRecords secret factors)).bind (fun result =>
    if 0 ≤ result.1 ∧ result.1 < (Q : Int) ∧
        ModularArithmetic.powMod generator result.1.toNat P =
          ModularArithmetic.powMod generator secret P then some result.1.toNat else none) = some secret
  rw [manual_crt_recovers secret bounded]
  change (if 0 ≤ (secret : Int) ∧ (secret : Int) < (Q : Int) ∧
    ModularArithmetic.powMod generator (secret : Int).toNat P =
      ModularArithmetic.powMod generator secret P then some (secret : Int).toNat else none) = some secret
  have integerUnder : (secret : Int) < (Q : Int) := by exact_mod_cast bounded
  simp only [Int.toNat_natCast, Int.natCast_nonneg, integerUnder, and_self, ite_true]

theorem source_failure_implies_false_match {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → Tag) (generator secret : Nat) (bounded : secret < Q)
    (failed : recover tag generator secret ≠ some secret) :
    ∃ order ∈ factors, ∃ guess < order, guess ≠ secret % order ∧
      unitTag tag ((certifiedHostBase order) ^ guess) =
        unitTag tag ((certifiedHostBase order) ^ secret) := by
  classical
  by_contra absent
  apply failed
  apply complete_source_recovery tag generator secret bounded
  intro order member guess within wrong equal
  exact absent ⟨order, member, guess, within, wrong, equal⟩

end Cryptopals.SubgroupHost57
