import CollisionSourceSearch
import CollisionConstructionCosts

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCrossController

open CollisionCacheRepresentation

variable {Input Output : Type} [DecidableEq Output]

def project (report : CollisionSourceSearch.NativeReport Input Output) :
    FiniteCrossSearch.Report Input Input :=
  ⟨report.hit.map (fun triple => (triple.1, triple.2.1)), report.calls⟩

def scan (rightMap : Input → Output) (encode : Output → Nat)
    (table : Nat → Option Input) : List Input → CollisionSourceSearch.NativeReport Input Output
  | [] => ⟨none, 0⟩
  | current :: rest =>
      let output := rightMap current
      match table (encode output) with
      | some earlier => ⟨some (earlier, current, output), 1⟩
      | none =>
          let following := scan rightMap encode table rest
          ⟨following.hit, following.calls + 1⟩

omit [DecidableEq Output] in
theorem scan_projection (rightMap : Input → Output) (encode : Output → Nat)
    (table : Nat → Option Input) (candidates : List Input) :
    project (scan rightMap encode table candidates) =
      crossScan rightMap (fun output => table (encode output)) candidates := by
  induction candidates with
  | nil => rfl
  | cons current rest ih =>
      cases matched : table (encode (rightMap current)) with
      | some earlier => simp [scan, project, crossScan, matched]
      | none =>
          have hit := congrArg FiniteCrossSearch.Report.hit ih
          have calls := congrArg FiniteCrossSearch.Report.calls ih
          change _ = _ at hit calls
          simp only [scan, project, crossScan, matched]
          rw [← hit, ← calls]
          rfl

omit [DecidableEq Output] in
theorem scan_output (rightMap : Input → Output) (encode : Output → Nat)
    (table : Nat → Option Input) (candidates : List Input) (left right : Input) (common : Output)
    (found : (scan rightMap encode table candidates).hit = some (left, right, common)) :
    rightMap right = common := by
  induction candidates with
  | nil => simp [scan] at found
  | cons current rest ih =>
      cases matched : table (encode (rightMap current)) with
      | none => exact ih (by simpa [scan, matched] using found)
      | some earlier =>
          simp only [scan, matched, Option.some.injEq, Prod.mk.injEq] at found
          rcases found with ⟨_, rfl, rfl⟩
          rfl

def search (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (lefts rights : List Input) : CollisionSourceSearch.NativeReport Input Output :=
  let table := buildCache (fun _ => none) (lefts.map fun value => (value, encode (leftMap value)))
  let result := scan rightMap encode table rights
  ⟨result.hit, lefts.length + result.calls⟩

omit [DecidableEq Output] in
theorem search_projection (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (lefts rights : List Input) :
    project (search leftMap rightMap encode lefts rights) =
      CollisionSourceSearch.indexedSearch encode leftMap rightMap lefts rights := by
  have same := scan_projection rightMap encode
    (buildCache (fun _ => none) (lefts.map fun value => (value, encode (leftMap value)))) rights
  have hit := congrArg FiniteCrossSearch.Report.hit same
  have calls := congrArg FiniteCrossSearch.Report.calls same
  simp only [project] at hit calls
  simp only [project, search, CollisionSourceSearch.indexedSearch]
  rw [hit, calls]

theorem search_bound (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : List Input) :
    (search leftMap rightMap encode lefts rights).calls ≤ lefts.length + rights.length := by
  have projection := congrArg FiniteCrossSearch.Report.calls (search_projection leftMap rightMap encode lefts rights)
  change (search leftMap rightMap encode lefts rights).calls = _ at projection
  rw [projection]
  exact CollisionSourceSearch.indexed_search_bound encode injective leftMap rightMap lefts rights

theorem search_sound (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : List Input)
    (left right : Input) (common : Output)
    (found : (search leftMap rightMap encode lefts rights).hit = some (left, right, common)) :
    left ∈ lefts ∧ right ∈ rights ∧ leftMap left = common ∧ rightMap right = common := by
  have projection := congrArg FiniteCrossSearch.Report.hit (search_projection leftMap rightMap encode lefts rights)
  have pairFound : (CollisionSourceSearch.indexedSearch encode leftMap rightMap lefts rights).hit =
      some (left, right) := by
    rw [← projection]
    simp [project, found]
  obtain ⟨leftIn, rightIn, equal⟩ :=
    CollisionSourceSearch.indexed_search_sound encode injective leftMap rightMap lefts rights left right pairFound
  have rightOutput := scan_output rightMap encode
    (buildCache (fun _ => none) (lefts.map fun value => (value, encode (leftMap value)))) rights left right common found
  exact ⟨leftIn, rightIn, equal.trans rightOutput, rightOutput⟩

theorem search_failure_iff (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : List Input) :
    (search leftMap rightMap encode lefts rights).hit = none ↔
      ∀ left ∈ lefts, ∀ right ∈ rights, leftMap left ≠ rightMap right := by
  have projection := congrArg FiniteCrossSearch.Report.hit (search_projection leftMap rightMap encode lefts rights)
  have empty : (search leftMap rightMap encode lefts rights).hit = none ↔
      (CollisionSourceSearch.indexedSearch encode leftMap rightMap lefts rights).hit = none := by
    rw [← projection]
    simp [project]
  exact empty.trans (CollisionSourceSearch.indexed_search_failure_iff encode injective leftMap rightMap lefts rights)

theorem search_completes (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : List Input)
    (intersection : ∃ left ∈ lefts, ∃ right ∈ rights, leftMap left = rightMap right) :
    ∃ triple, (search leftMap rightMap encode lefts rights).hit = some triple := by
  cases hit : (search leftMap rightMap encode lefts rights).hit with
  | some triple => exact ⟨triple, rfl⟩
  | none =>
      obtain ⟨left, leftIn, right, rightIn, same⟩ := intersection
      exact False.elim ((search_failure_iff leftMap rightMap encode injective lefts rights).mp hit
        left leftIn right rightIn same)

def batches (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (lefts rights : Nat → List Input) : List Nat → CollisionSourceSearch.NativeReport Input Output
  | [] => ⟨none, 0⟩
  | count :: rest =>
      let attempt := search leftMap rightMap encode (lefts count) (rights count)
      match attempt.hit with
      | some _ => attempt
      | none =>
          let following := batches leftMap rightMap encode lefts rights rest
          ⟨following.hit, attempt.calls + following.calls⟩

omit [DecidableEq Output] in
theorem batches_origin (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (lefts rights : Nat → List Input) (counts : List Nat) (triple : Input × Input × Output)
    (found : (batches leftMap rightMap encode lefts rights counts).hit = some triple) :
    ∃ count ∈ counts, (search leftMap rightMap encode (lefts count) (rights count)).hit = some triple := by
  induction counts with
  | nil => simp [batches] at found
  | cons count rest ih =>
      cases hit : (search leftMap rightMap encode (lefts count) (rights count)).hit with
      | some triple' => exact ⟨count, by simp, by simpa [batches, hit] using found⟩
      | none =>
          obtain ⟨later, member, localHit⟩ := ih (by simpa [batches, hit] using found)
          exact ⟨later, List.mem_cons_of_mem _ member, localHit⟩

theorem batches_failure_iff (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : Nat → List Input) (counts : List Nat) :
    (batches leftMap rightMap encode lefts rights counts).hit = none ↔
      ∀ count ∈ counts, ∀ left ∈ lefts count, ∀ right ∈ rights count, leftMap left ≠ rightMap right := by
  induction counts with
  | nil => simp [batches]
  | cons count rest ih =>
      cases hit : (search leftMap rightMap encode (lefts count) (rights count)).hit with
      | none =>
          have first := (search_failure_iff leftMap rightMap encode injective (lefts count) (rights count)).mp hit
          simp only [batches, hit, ih, List.mem_cons, forall_eq_or_imp]
          exact ⟨fun rest => ⟨first, rest⟩, fun both => both.2⟩
      | some triple =>
          simp only [batches, hit, Option.some_ne_none, false_iff, not_forall]
          obtain ⟨leftIn, rightIn, equal, rightOutput⟩ :=
            search_sound leftMap rightMap encode injective (lefts count) (rights count)
              triple.1 triple.2.1 triple.2.2 hit
          exact ⟨count, by simp, triple.1, leftIn, triple.2.1, rightIn, by simpa using equal.trans rightOutput.symm⟩

theorem batches_work_bound (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : Nat → List Input) (counts : List Nat)
    (widths : ∀ count ∈ counts, (lefts count).length = count ∧ (rights count).length = count) :
    (batches leftMap rightMap encode lefts rights counts).calls ≤ (counts.map (2 * ·)).sum := by
  induction counts with
  | nil => simp [batches]
  | cons count rest ih =>
      have size := widths count (by simp)
      have first := search_bound leftMap rightMap encode injective (lefts count) (rights count)
      rw [size.1, size.2] at first
      have tail := ih (fun value member => widths value (List.mem_cons_of_mem _ member))
      cases hit : (search leftMap rightMap encode (lefts count) (rights count)).hit <;>
        simp only [batches, hit, List.map_cons, List.sum_cons] <;> omega

theorem doubling_work_bound (leftMap rightMap : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (lefts rights : Nat → List Input) (first rounds : Nat)
    (widths : ∀ count ∈ CollisionSearchSchedule.budgets first rounds,
      (lefts count).length = count ∧ (rights count).length = count) :
    (batches leftMap rightMap encode lefts rights (CollisionSearchSchedule.budgets first rounds)).calls ≤
      CollisionSearchSchedule.completeBatchCap first rounds := by
  have bound := batches_work_bound leftMap rightMap encode injective lefts rights
    (CollisionSearchSchedule.budgets first rounds) widths
  simpa only [CollisionSearchSchedule.budgets, CollisionSearchSchedule.completeBatchCap,
    List.map_map, Function.comp_def, Nat.mul_assoc] using bound

end Cryptopals.CollisionCrossController
