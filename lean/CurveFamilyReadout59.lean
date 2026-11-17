import SubgroupReadoutWork57

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveFamilyReadout59
open SubgroupCrt57

/-- A public curve label and requested subgroup order. -/
abbrev Query := Nat × Nat

def moduli (queries : List Query) : List Nat := queries.map Prod.snd

def records (secret : Nat) (queries : List Query) : List Congruence :=
  SubgroupReadout57.records secret (moduli queries)

variable {G : Nat → Type} [∀ curve, CommGroup (G curve)]
variable {Tag : Type} [DecidableEq Tag]

/-- Different queries may belong to different groups. Only public bases and
observed tags enter the incremental residue program. -/
def collect (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag) :
    List Query → Option (List Congruence) × Nat
  | [] => (some [], 0)
  | query :: rest =>
      let first := SubgroupSource57.scanFrom (bases query) (tag query) (observed query) query.2 0 1
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collect bases tag observed rest
          (tail.1.map (fun inputs => ((residue : Int), query.2) :: inputs), first.2 + tail.2)

theorem collection_work (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag) (queries : List Query) :
    (collect bases tag observed queries).2 ≤ (moduli queries).sum := by
  induction queries with
  | nil => simp [collect, moduli]
  | cons query rest ih =>
      simp only [moduli] at ih
      have first := SubgroupSource57.scan_count_bounded (bases query) (tag query) (observed query) query.2 0 1
      simp only [collect]
      split <;> simp only [moduli, List.map_cons, List.sum_cons] <;> omega

theorem collection_recovers (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (secret : Nat)
    (positive : ∀ query ∈ queries, 0 < query.2)
    (exactOrder : ∀ query ∈ queries, orderOf (bases query) = query.2)
    (honest : ∀ query ∈ queries, observed query = tag query (bases query ^ secret))
    (separated : ∀ query ∈ queries, ∀ guess < query.2, guess ≠ secret % query.2 →
      tag query (bases query ^ guess) ≠ observed query) :
    (collect bases tag observed queries).1 = some (records secret queries) := by
  induction queries with
  | nil => rfl
  | cons query rest ih =>
      have member : query ∈ query :: rest := by simp
      have first := SubgroupSource57.scan_recovers_no_false_match (bases query) query.2 secret (tag query)
        (positive query member) (exactOrder query member)
        (fun guess within wrong => by rw [← honest query member]; exact separated query member guess within wrong)
      change (SubgroupSource57.scanFrom (bases query) (tag query) (tag query (bases query ^ secret)) query.2 0 1).1 = _ at first
      rw [← honest query member] at first
      have tail := ih (fun value inside => positive value (by simp [inside]))
        (fun value inside => exactOrder value (by simp [inside]))
        (fun value inside => honest value (by simp [inside]))
        (fun value inside => separated value (by simp [inside]))
      simp only [collect, first, tail, records, moduli, SubgroupReadout57.records, List.map_cons, Option.map_some]

theorem collected_length (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (inputs : List Congruence)
    (returned : (collect bases tag observed queries).1 = some inputs) : inputs.length = queries.length := by
  induction queries generalizing inputs with
  | nil =>
      have same : [] = inputs := by simpa only [collect, Option.some.injEq] using returned
      subst inputs
      rfl
  | cons query rest ih =>
      cases first : (SubgroupSource57.scanFrom (bases query) (tag query) (observed query) query.2 0 1).1 with
      | none => simp only [collect, first] at returned; cases returned
      | some value =>
          cases tail : (collect bases tag observed rest).1 with
          | none => simp only [collect, first, tail, Option.map_none] at returned; cases returned
          | some tailInputs =>
              have same : ((value : Int), query.2) :: tailInputs = inputs := by
                simpa only [collect, first, tail, Option.map_some, Option.some.injEq] using returned
              subst inputs
              simp only [List.length_cons, ih tailInputs tail]

theorem actual_residue_retained (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (query : Query) (secret : Nat) (positive : 0 < query.2)
    (exactOrder : orderOf (bases query) = query.2)
    (honest : observed query = tag query (bases query ^ secret)) :
    secret % query.2 ∈ SubgroupReadoutWork57.matchingResidues (bases query) (tag query) (observed query) query.2 :=
  SubgroupReadoutWork57.actual_residue_retained (bases query) (tag query) (observed query) query.2 secret positive exactOrder honest

def client {H : Type} [CommGroup H] [DecidableEq H]
    (bases : (query : Query) → G query.1) (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (bound : Nat) (generator publicElement : H) : Option Nat := do
  let inputs ← (collect bases tag observed queries).1
  let state ← SubgroupCrt57.run inputs
  if bound ≤ state.2 ∧ 0 ≤ state.1 ∧ state.1.toNat < bound ∧ generator ^ state.1.toNat = publicElement
    then some state.1.toNat else none

theorem complete_client {H : Type} [CommGroup H] [DecidableEq H]
    (bases : (query : Query) → G query.1) (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (bound secret : Nat) (generator publicElement : H)
    (nonempty : queries ≠ []) (positive : ∀ query ∈ queries, 0 < query.2)
    (exactOrder : ∀ query ∈ queries, orderOf (bases query) = query.2)
    (honest : ∀ query ∈ queries, observed query = tag query (bases query ^ secret))
    (separated : ∀ query ∈ queries, ∀ guess < query.2, guess ≠ secret % query.2 →
      tag query (bases query ^ guess) ≠ observed query)
    (wide : bound ≤ (moduli queries).foldl Nat.lcm 1) (within : secret < bound)
    (publicValue : publicElement = generator ^ secret) :
    client bases tag observed queries bound generator publicElement = some secret := by
  have collected := collection_recovers bases tag observed queries secret positive exactOrder honest separated
  have positiveModuli : ∀ order ∈ moduli queries, 0 < order := by
    intro order member
    obtain ⟨query, present, rfl⟩ := List.mem_map.mp member
    exact positive query present
  have nonemptyRecords : records secret queries ≠ [] := by
    simpa [records, SubgroupReadout57.records, moduli] using nonempty
  have assembled := SubgroupCrt57.run_recovers_actual (secret : Int) (records secret queries) nonemptyRecords
    (SubgroupReadout57.records_consistent (moduli queries) secret positiveModuli)
  have period := SubgroupCrt57.period_of_mapped_records (moduli queries) (fun order => ((secret % order : Nat) : Int)) 1
  change periodFrom (records secret queries) 1 = _ at period
  rw [period] at assembled
  have limit : (secret : Int) < ((moduli queries).foldl Nat.lcm 1 : Nat) := by exact_mod_cast (lt_of_lt_of_le within wide)
  rw [Int.emod_eq_of_lt (Int.natCast_nonneg secret) limit] at assembled
  rw [client, collected]
  change (SubgroupCrt57.run (records secret queries)).bind _ = some secret
  rw [assembled]
  simp [wide, within, publicValue]

theorem client_sound {H : Type} [CommGroup H] [DecidableEq H]
    (bases : (query : Query) → G query.1) (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (bound : Nat) (generator publicElement : H) (answer : Nat)
    (returned : client bases tag observed queries bound generator publicElement = some answer) :
    answer < bound ∧ generator ^ answer = publicElement := by
  cases scanned : (collect bases tag observed queries).1 with
  | none => simp [client, scanned] at returned
  | some inputs =>
      cases assembled : SubgroupCrt57.run inputs with
      | none => simp [client, scanned, assembled] at returned
      | some state =>
          have final : (if bound ≤ state.2 ∧ 0 ≤ state.1 ∧ state.1.toNat < bound ∧ generator ^ state.1.toNat = publicElement
              then some state.1.toNat else none) = some answer := by
            simpa [client, scanned, assembled] using returned
          split at final
          · rename_i checked
            cases final
            exact ⟨checked.2.2.1, checked.2.2.2⟩
          · cases final

theorem wrong_output_impossible {H : Type} [CommGroup H] [DecidableEq H]
    (bases : (query : Query) → G query.1) (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (bound secret answer : Nat) (generator publicElement : H)
    (within : secret < bound) (orderBound : bound ≤ orderOf generator) (publicValue : publicElement = generator ^ secret)
    (returned : client bases tag observed queries bound generator publicElement = some answer) : answer = secret := by
  have checked := client_sound bases tag observed queries bound generator publicElement answer returned
  exact pow_injOn_Iio_orderOf (checked.1.trans_le orderBound) (within.trans_le orderBound) (checked.2.trans publicValue)

theorem actual_crt_work (bases : (query : Query) → G query.1)
    (tag : (query : Query) → G query.1 → Tag) (observed : Query → Tag)
    (queries : List Query) (inputs : List Congruence)
    (returned : (collect bases tag observed queries).1 = some inputs) :
    (SubgroupReadoutWork57.countedFold inputs (0, 1)).2 ≤ queries.length := by
  have cost := SubgroupReadoutWork57.fold_work inputs (0, 1)
  rw [collected_length bases tag observed queries inputs returned] at cost
  exact cost

end Cryptopals.CurveFamilyReadout59
