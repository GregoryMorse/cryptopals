import PrattTree

set_option autoImplicit false

/-! Finite Lucas-Pratt certificate construction from an integer. A
checked integer trial factorizer supplies the factors, and a streaming scan finds
the least canonical witness. Work includes all rejected candidates. -/
namespace Cryptopals.PrattConstruct

open PrattTree

private theorem length_le_binary_log (factors : List Nat) (two : ∀ q ∈ factors, 2 ≤ q) :
    factors.length ≤ Nat.log 2 factors.prod := by
  apply Nat.le_log_of_pow_le (by decide : 1 < (2 : Nat))
  induction factors with
  | nil => rfl
  | cons head tail ih =>
    rw [List.length_cons, Nat.pow_succ, List.prod_cons]
    rw [Nat.mul_comm ((2 : Nat) ^ tail.length) 2]
    exact Nat.mul_le_mul (two head List.mem_cons_self)
      (ih (fun q member => two q (List.mem_cons_of_mem _ member)))

structure FactorReport where
  factors : List Nat
  tested : Nat

private theorem square_guard_le (candidate n : Nat) (two : 2 ≤ candidate)
    (fits : candidate * candidate ≤ n) : candidate ≤ n := by
  calc
    _ = candidate * 1 := (Nat.mul_one _).symm
    _ ≤ candidate * candidate := Nat.mul_le_mul_left _ (by omega)
    _ ≤ n := fits

private def trialFrom (n candidate : Nat) (two : 2 ≤ candidate) : FactorReport :=
  if _active : 1 < n ∧ candidate * candidate ≤ n then
    if _divides : candidate ∣ n then
      let rest := trialFrom (n / candidate) candidate two
      ⟨candidate :: rest.factors, rest.tested + 1⟩
    else
      let rest := trialFrom n (candidate + 1) (by omega)
      ⟨rest.factors, rest.tested + 1⟩
  else ⟨if 1 < n then [n] else [], 0⟩
termination_by n + 1 - candidate
decreasing_by
  · have within := square_guard_le candidate n two _active.2
    have smaller := Nat.div_lt_self (by omega : 0 < n) (by omega : 1 < candidate)
    omega
  · have within := square_guard_le candidate n two _active.2
    omega

private def ClearBelow (n candidate : Nat) : Prop :=
  ∀ divisor, 2 ≤ divisor → divisor < candidate → ¬ divisor ∣ n

private theorem trial_correct (n candidate : Nat) (two : 2 ≤ candidate)
    (positive : 0 < n) (clear : ClearBelow n candidate) :
    let report := trialFrom n candidate two
    report.factors.prod = n ∧
      (∀ q ∈ report.factors, q.Prime ∧ q ≤ n) ∧ report.tested ≤ n + 1 - candidate := by
  by_cases active : 1 < n ∧ candidate * candidate ≤ n
  · have within := square_guard_le candidate n two active.2
    by_cases divides : candidate ∣ n
    · have smaller := Nat.div_lt_self positive (by omega : 1 < candidate)
      have quotientPositive := Nat.div_pos within (by omega : 0 < candidate)
      have quotDvd : n / candidate ∣ n := ⟨candidate, (Nat.div_mul_cancel divides).symm⟩
      have stillClear : ClearBelow (n / candidate) candidate :=
        fun q atLeast before member => clear q atLeast before (member.trans quotDvd)
      have prior := trial_correct (n / candidate) candidate two quotientPositive stillClear
      have prime : candidate.Prime := Nat.prime_def_lt'.mpr
        ⟨two, fun q atLeast before member => clear q atLeast before (member.trans divides)⟩
      rw [trialFrom, dite_eq_left active, dite_eq_left divides]
      refine ⟨?_, ?_, ?_⟩
      · rw [List.prod_cons, prior.1, Nat.mul_comm, Nat.div_mul_cancel divides]
      · intro q member
        rcases List.mem_cons.mp member with rfl | earlier
        · exact ⟨prime, within⟩
        · have factor := prior.2.1 q earlier
          exact ⟨factor.1, factor.2.trans (Nat.div_le_self _ _)⟩
      · have cost := prior.2.2
        change (trialFrom (n / candidate) candidate two).tested + 1 ≤ n + 1 - candidate
        omega
    · have cleared : ClearBelow n (candidate + 1) := by
        intro q lower upper
        by_cases same : q = candidate
        · simpa only [same] using divides
        · exact clear q lower (by omega)
      have prior := trial_correct n (candidate + 1) (by omega) positive cleared
      rw [trialFrom, dite_eq_left active, dite_eq_right divides]
      refine ⟨prior.1, prior.2.1, ?_⟩
      have cost := prior.2.2
      change (trialFrom n (candidate + 1) (by omega)).tested + 1 ≤ n + 1 - candidate
      omega
  · rw [trialFrom, dite_eq_right active]
    by_cases large : 1 < n
    · have prime : n.Prime := by
        by_contra composite
        have least := Nat.minFac_prime (by omega : n ≠ 1)
        have small : n.minFac < candidate := by
          by_contra! later
          have bound := Nat.mul_le_mul later later
          have square := Nat.minFac_sq_le_self positive composite
          rw [Nat.pow_two] at square
          exact active ⟨large, bound.trans square⟩
        exact clear _ least.two_le small (Nat.minFac_dvd _)
      simp only [ite_eq_left large, List.prod_cons, List.prod_nil, Nat.mul_one]
      refine ⟨trivial, ?_, Nat.zero_le _⟩
      intro q member
      have same : q = n := List.mem_singleton.mp member
      subst q
      exact ⟨prime, le_rfl⟩
    · have one : n = 1 := by omega
      simp [one]
termination_by n + 1 - candidate
decreasing_by all_goals omega

def completeFactors (n : Nat) : FactorReport := trialFrom n 2 (by decide)

structure FactorSpec (n : Nat) (result : FactorReport) : Prop where
  product : result.factors.prod = n
  prime : ∀ q ∈ result.factors, q.Prime
  bounded : ∀ q ∈ result.factors, q ≤ n
  length_le : result.factors.length ≤ Nat.log 2 n
  tested_le : result.tested ≤ n

theorem complete_factors_spec (n : Nat) (positive : 0 < n) :
    FactorSpec n (completeFactors n) := by
  have clear : ClearBelow n 2 := fun _ low high => (Nat.not_lt_of_ge low high).elim
  obtain ⟨exactProduct, approved, cost⟩ := trial_correct n 2 (by decide) positive clear
  refine ⟨exactProduct, fun q member => (approved q member).1, fun q member => (approved q member).2, ?_, ?_⟩
  · have bound := length_le_binary_log (completeFactors n).factors (fun q m => (approved q m).1.two_le)
    change (completeFactors n).factors.prod = n at exactProduct
    rwa [exactProduct] at bound
  · exact cost.trans (by omega)

/-- Test consecutive candidates with constant list space. The recursion is
bounded by the number of remaining candidates. -/
def witnessScan (eligible : Nat → Bool) : Nat → Nat → Option Nat
  | 0, _ => none
  | fuel + 1, first =>
    if eligible first then some first else witnessScan eligible fuel (first + 1)

def WitnessSpec (eligible : Nat → Bool) (fuel first : Nat) : Option Nat → Prop
  | none => ∀ candidate, first ≤ candidate → candidate < first + fuel → eligible candidate = false
  | some candidate =>
    first ≤ candidate ∧ candidate < first + fuel ∧ eligible candidate = true ∧
      ∀ earlier, first ≤ earlier → earlier < candidate → eligible earlier = false

theorem witness_scan_spec (eligible : Nat → Bool) (fuel first : Nat) :
    WitnessSpec eligible fuel first (witnessScan eligible fuel first) := by
  induction fuel generalizing first with
  | zero =>
    simp only [witnessScan, WitnessSpec]
    intro candidate atLeast before
    omega
  | succ fuel ih =>
    cases check : eligible first with
    | true =>
      simp only [witnessScan, check, ite_true, WitnessSpec]
      exact ⟨le_rfl, by omega, trivial, fun earlier atLeast before => by omega⟩
    | false =>
      simp only [witnessScan, check, Bool.false_eq_true, ite_false]
      have next := ih (first + 1)
      cases answer : witnessScan eligible fuel (first + 1) with
      | none =>
        rw [answer] at next
        intro candidate atLeast before
        by_cases same : candidate = first
        · simpa only [same] using check
        · exact next candidate (by omega) (by omega)
      | some candidate =>
        rw [answer] at next
        obtain ⟨atLeast, within, works, earlier⟩ := next
        refine ⟨by omega, by omega, works, ?_⟩
        intro previous after before
        by_cases same : previous = first
        · simpa only [same] using check
        · exact earlier previous (by omega) before

theorem checked_witness_prime (n witness : Nat) (factors : List Nat)
    (primes : ∀ q ∈ factors, q.Prime) (accepted : localCheck n witness factors = true) :
    n.Prime := by
  obtain ⟨large, _, product, full, lower⟩ := (local_check_iff n witness factors).mp accepted
  apply lucas_primality n (witness : ZMod n) ((residue_test_iff n witness (n - 1) large).mp full)
  intro q prime divides
  have member := mem_list_primes_of_dvd_prod prime.prime (fun r inside => (primes r inside).prime)
    (product.symm ▸ divides)
  exact (not_congr (residue_test_iff n witness ((n - 1) / q) large)).mp (lower q member)

theorem canonical_witness_exists (n : Nat) (factors : List Nat) (prime : n.Prime)
    (primes : ∀ q ∈ factors, q.Prime) (product : factors.prod = n - 1) :
    ∃ witness < n, localCheck n witness factors = true := by
  obtain ⟨a, full, lower⟩ := reverse_lucas_primality n prime
  have : NeZero n := ⟨prime.ne_zero⟩
  have lift : (a.val : ZMod n) = a := ZMod.natCast_zmod_val a
  refine ⟨a.val, ZMod.val_lt a, (local_check_iff n a.val factors).mpr
    ⟨prime.two_le, ZMod.val_lt a, product, ?_, ?_⟩⟩
  · exact (residue_test_iff n a.val (n - 1) prime.two_le).mpr (lift.symm ▸ full)
  · intro q member
    apply (not_congr (residue_test_iff n a.val ((n - 1) / q) prime.two_le)).mpr
    rw [lift]
    exact lower q (primes q member) (product ▸ List.dvd_prod member)

structure Report where
  certificate : Option Certificate
  factorTests : Nat
  powerBudget : Nat

private def collect : List Report → Option (List Certificate)
  | [] => some []
  | report :: tail => do
    let tree ← report.certificate
    let children ← collect tail
    pure (tree :: children)

private def decisions (reports : List Report) : Nat := (reports.map Report.factorTests).sum
private def powers (reports : List Report) : Nat := (reports.map Report.powerBudget).sum

private def assemble (n witness : Nat) (factors : FactorReport) (reports : List Report) : Report :=
  ⟨(collect reports).map (Certificate.node n witness), factors.tested + decisions reports,
    (witness + 1) * (factors.factors.length + 1) + powers reports⟩

/-- This constructor begins with the integer alone. The reported power budget
reserves all local checks for each attempted witness, including failed ones. -/
def generate (n : Nat) : Report :=
  if _large : 2 ≤ n then
    let factors := completeFactors (n - 1)
    match witnessScan (fun a => localCheck n a factors.factors) n 0 with
    | none => ⟨none, factors.tested, n * (factors.factors.length + 1)⟩
    | some witness =>
      assemble n witness factors (factors.factors.attach.map fun q => generate q.val)
  else ⟨none, 0, 0⟩
termination_by n
decreasing_by
  have bound := (complete_factors_spec (n - 1) (by omega)).bounded q.val q.property
  omega

structure Success (n : Nat) (result : Report) (tree : Certificate) : Prop where
  label : value tree = n
  valid : validate tree = true
  factorTests_le : result.factorTests ≤ n * nodeCount tree
  powerBudget_le : result.powerBudget ≤ n * powerChecks tree

def Specification (n : Nat) (result : Report) : Prop :=
  match result.certificate with
  | none => ¬ n.Prime ∧ result.factorTests ≤ n ∧ result.powerBudget ≤ n * (Nat.log 2 (n - 1) + 1)
  | some tree => Success n result tree

private theorem collected_success (run : Nat → Report) (factors : List Nat) (ceiling : Nat)
    (ready : ∀ q ∈ factors, ∃ tree, (run q).certificate = some tree ∧ Success q (run q) tree)
    (bounded : ∀ q ∈ factors, q ≤ ceiling) :
    ∃ trees : List Certificate, collect (factors.map run) = some trees ∧
      trees.map value = factors ∧ (∀ tree ∈ trees, validate tree = true) ∧
      decisions (factors.map run) ≤ ceiling * (trees.map nodeCount).sum ∧
      powers (factors.map run) ≤ ceiling * (trees.map powerChecks).sum := by
  induction factors with
  | nil => exact ⟨[], rfl, rfl, by simp, by simp [decisions], by simp [powers]⟩
  | cons q tail ih =>
    obtain ⟨head, found, accepted⟩ := ready q List.mem_cons_self
    obtain ⟨trees, restored, labels, valid, tests, work⟩ := ih
      (fun p member => ready p (List.mem_cons_of_mem _ member))
      (fun p member => bounded p (List.mem_cons_of_mem _ member))
    have inside := bounded q List.mem_cons_self
    refine ⟨head :: trees, ?_, ?_, ?_, ?_, ?_⟩
    · simp [collect, found, restored]
    · simp [accepted.label, labels]
    · intro tree member
      rcases List.mem_cons.mp member with rfl | later
      · exact accepted.valid
      · exact valid tree later
    · simp only [decisions, List.map_cons, List.sum_cons, Nat.mul_add] at tests ⊢
      exact Nat.add_le_add (accepted.factorTests_le.trans (Nat.mul_le_mul_right _ inside)) tests
    · simp only [powers, List.map_cons, List.sum_cons, Nat.mul_add] at work ⊢
      exact Nat.add_le_add (accepted.powerBudget_le.trans (Nat.mul_le_mul_right _ inside)) work

theorem generate_spec (n : Nat) : Specification n (generate n) := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    by_cases large : 2 ≤ n
    · let factors := completeFactors (n - 1)
      have checked : FactorSpec (n - 1) factors := complete_factors_spec (n - 1) (by omega)
      let eligible := fun a => localCheck n a factors.factors
      have scan := witness_scan_spec eligible n 0
      cases picked : witnessScan eligible n 0 with
      | none =>
        rw [picked] at scan
        have notPrime : ¬ n.Prime := by
          intro prime
          obtain ⟨witness, within, passes⟩ :=
            canonical_witness_exists n factors.factors prime checked.prime checked.product
          have rejected := scan witness (Nat.zero_le _) (by simpa only [Nat.zero_add] using within)
          exact Bool.noConfusion (passes.symm.trans rejected)
        rw [generate, dite_eq_left large]
        change Specification n (match witnessScan eligible n 0 with
          | none => ⟨none, factors.tested, n * (factors.factors.length + 1)⟩
          | some witness => assemble n witness factors (factors.factors.attach.map fun q => generate q.val))
        rw [picked]
        exact ⟨notPrime, checked.tested_le.trans (Nat.sub_le _ _),
          Nat.mul_le_mul_left _ (Nat.succ_le_succ checked.length_le)⟩
      | some witness =>
        rw [picked] at scan
        obtain ⟨_, within, passes, _⟩ := scan
        have ready : ∀ q ∈ factors.factors, ∃ tree,
            (generate q).certificate = some tree ∧ Success q (generate q) tree := by
          intro q member
          have cap := checked.bounded q member
          have proof := ih q (by omega)
          cases built : (generate q).certificate with
          | none =>
            rw [Specification, built] at proof
            exact False.elim (proof.1 (checked.prime q member))
          | some tree =>
            rw [Specification, built] at proof
            exact ⟨tree, rfl, proof⟩
        obtain ⟨trees, restored, labels, valid, tests, work⟩ :=
          collected_success generate factors.factors n ready
            (fun q member => (checked.bounded q member).trans (Nat.sub_le _ _))
        rw [generate, dite_eq_left large]
        change Specification n (match witnessScan eligible n 0 with
          | none => ⟨none, factors.tested, n * (factors.factors.length + 1)⟩
          | some witness => assemble n witness factors (factors.factors.attach.map fun q => generate q.val))
        rw [picked, List.attach_map_val]
        simp only [Specification, assemble, restored, Option.map_some]
        refine ⟨rfl, (validate_node_iff n witness trees).mpr ⟨?_, valid⟩, ?_, ?_⟩
        · simpa only [labels] using passes
        · rw [nodeCount, List.attach_map_val]
          change factors.tested + decisions (factors.factors.map generate) ≤
            n * (1 + (trees.map nodeCount).sum)
          rw [Nat.mul_add, Nat.mul_one]
          exact Nat.add_le_add (checked.tested_le.trans (Nat.sub_le _ _)) tests
        · have first : (witness + 1) * (factors.factors.length + 1) ≤ n * (trees.length + 1) := by
            have sameLength := congrArg List.length labels
            rw [List.length_map] at sameLength
            rw [sameLength]
            exact Nat.mul_le_mul_right _ (by omega)
          rw [powerChecks, List.attach_map_val]
          change (witness + 1) * (factors.factors.length + 1) + powers (factors.factors.map generate) ≤
            n * (1 + trees.length + (trees.map powerChecks).sum)
          rw [Nat.mul_add n (1 + trees.length), Nat.add_comm 1 trees.length]
          exact Nat.add_le_add first work
    · rw [generate, dite_eq_right large]
      exact ⟨fun prime => large prime.two_le, Nat.zero_le _, Nat.zero_le _⟩

theorem prime_construction_bound (n : Nat) :
    n.Prime ↔ ∃ tree, (generate n).certificate = some tree ∧ value tree = n ∧
      validate tree = true ∧ (generate n).factorTests ≤ n * nodeBudget n ∧
      (generate n).powerBudget ≤ n * (2 * nodeBudget n - 1) := by
  constructor
  · intro prime
    have result := generate_spec n
    cases produced : (generate n).certificate with
    | none =>
      rw [Specification, produced] at result
      exact False.elim (result.1 prime)
    | some tree =>
      rw [Specification, produced] at result
      have nodes := node_count_bound tree result.valid
      rw [result.label] at nodes
      have checks := power_checks_eq tree
      have powerBound : powerChecks tree ≤ 2 * nodeBudget n - 1 := by omega
      exact ⟨tree, rfl, result.label, result.valid,
        result.factorTests_le.trans (Nat.mul_le_mul_left _ nodes),
        result.powerBudget_le.trans (Nat.mul_le_mul_left _ powerBound)⟩
  · rintro ⟨tree, _, label, valid, _, _⟩
    exact label ▸ validate_sound tree valid

end Cryptopals.PrattConstruct
