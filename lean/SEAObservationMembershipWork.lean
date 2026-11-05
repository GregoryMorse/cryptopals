import SEAFieldScalarWork

set_option autoImplicit false

/-! The short-circuit membership part of the source observation certifier.
Python normalizes the independently computed residue once before its generator;
C# normalizes it at each visited candidate. Both stop at the first match.
Prices use the existing signed integer arithmetic model and include every
visited candidate. -/
namespace Cryptopals.SEAObservationMembershipWork

open SchoofCrtStepWork SEAFieldScalarWork

structure Report where
  found : Bool
  visited : List Int
  work : Nat

def key (csharp : Bool) (ell : Nat) (residue : Int) : Int :=
  if csharp then normalize true ell residue else residue

def rowCost (csharp : Bool) (ell : Nat) (residue candidate : Int) : Nat :=
  normalizeCost csharp ell candidate +
    (if csharp then normalizeCost true ell residue else 0) +
    charge (normalize csharp ell candidate) (key csharp ell residue) + 5

def scan (csharp : Bool) (ell : Nat) (residue : Int) : List Int → Report
  | [] => ⟨false, [], 1⟩
  | candidate :: rest =>
      if normalize csharp ell candidate = key csharp ell residue then
        ⟨true, [candidate], rowCost csharp ell residue candidate + 1⟩
      else
        let tail := scan csharp ell residue rest
        ⟨tail.found, candidate :: tail.visited,
          rowCost csharp ell residue candidate + tail.work + 1⟩

def compute (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) : Report :=
  if csharp then scan true ell residue candidates else
    let run := scan false ell (normalize false ell residue) candidates
    { run with work := normalizeCost false ell residue + run.work + 1 }

theorem scan_found (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) :
    (scan csharp ell residue candidates).found = true ↔
      key csharp ell residue ∈ candidates.map (normalize csharp ell) := by
  induction candidates with
  | nil => simp [scan]
  | cons candidate rest ih =>
      by_cases hit : normalize csharp ell candidate = key csharp ell residue
      · simp [scan, hit]
      · simp [scan, hit, ih, Ne.symm hit]

theorem compute_found (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) :
    (compute csharp ell residue candidates).found = true ↔
      residue % (ell : Int) ∈ candidates.map (fun c => c % (ell : Int)) := by
  have normal : ∀ host, normalize host ell = fun c => c % (ell : Int) :=
    fun host => funext (normalize_exact host ell positive)
  cases csharp <;>
    simp only [compute, Bool.false_eq_true, ite_false, ite_true, scan_found, key,
      normal]

theorem scan_visited_prefix (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) :
    (scan csharp ell residue candidates).visited <+: candidates := by
  induction candidates with
  | nil => exact List.prefix_refl []
  | cons candidate rest ih =>
      by_cases hit : normalize csharp ell candidate = key csharp ell residue
      · simp only [scan, hit, ite_true]
        exact ⟨rest, rfl⟩
      · obtain ⟨suffix, append⟩ := ih
        exact ⟨suffix, by simp only [scan, hit, ite_false, List.cons_append, append]⟩

theorem scan_visit_bound (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) :
    (scan csharp ell residue candidates).visited.length ≤ candidates.length :=
  (scan_visited_prefix csharp ell residue candidates).length_le

theorem scan_miss_visits_all (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) (miss : (scan csharp ell residue candidates).found = false) :
    (scan csharp ell residue candidates).visited = candidates := by
  induction candidates with
  | nil => rfl
  | cons candidate rest ih =>
      by_cases hit : normalize csharp ell candidate = key csharp ell residue
      · simp [scan, hit] at miss
      · simp only [scan, hit, ite_false] at miss ⊢
        exact congrArg (List.cons candidate) (ih miss)

theorem scan_last_hit (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) (hit : (scan csharp ell residue candidates).found = true) :
    ∃ before candidate,
      (scan csharp ell residue candidates).visited = before ++ [candidate] ∧
      (∀ old ∈ before, normalize csharp ell old ≠ key csharp ell residue) ∧
      normalize csharp ell candidate = key csharp ell residue := by
  induction candidates with
  | nil => simp [scan] at hit
  | cons candidate rest ih =>
      by_cases first : normalize csharp ell candidate = key csharp ell residue
      · exact ⟨[], candidate, by simp [scan, first], by simp, first⟩
      · simp only [scan, first, ite_false] at hit
        obtain ⟨before, last, visited, misses, found⟩ := ih hit
        refine ⟨candidate :: before, last, ?_, ?_, found⟩
        · simp only [scan, first, ite_false, visited, List.cons_append]
        · intro old member
          rcases List.mem_cons.mp member with rfl | member
          · exact first
          · exact misses old member

theorem compute_visited_prefix (csharp : Bool) (ell : Nat) (residue : Int)
    (candidates : List Int) :
    (compute csharp ell residue candidates).visited <+: candidates := by
  cases csharp <;>
    exact scan_visited_prefix _ _ _ _

def rowBudget (ell inputBits : Nat) : Nat :=
  2 * normalizeBudget ell inputBits + (2 * (inputBits + ell.size) + 1)^2 + 5

def scanBudget (ell inputBits count : Nat) : Nat :=
  count * (rowBudget ell inputBits + 1) + 1

def budget (ell inputBits count : Nat) : Nat :=
  normalizeBudget ell inputBits +
    scanBudget ell (inputBits + ell.size) count + 1

theorem row_complete_cost (csharp : Bool) (ell inputBits : Nat) (positive : 0 < ell)
    (residue candidate : Int) (hr : residue.natAbs.size ≤ inputBits)
    (hc : candidate.natAbs.size ≤ inputBits) :
    rowCost csharp ell residue candidate ≤ rowBudget ell inputBits := by
  have first := normalize_complete_cost csharp ell inputBits positive candidate hc
  have second := normalize_complete_cost true ell inputBits positive residue hr
  have left := normalize_bits csharp ell positive candidate
  have right : (key csharp ell residue).natAbs.size ≤ inputBits + ell.size := by
    cases csharp
    · exact hr.trans (by omega)
    · exact (normalize_bits true ell positive residue).trans (by omega)
  have comparison := charge_bound (normalize csharp ell candidate) (key csharp ell residue)
    (inputBits + ell.size) (left.trans (by omega)) right
  unfold rowCost rowBudget
  cases csharp <;> simp only [Bool.false_eq_true, ite_false, ite_true] <;> omega

theorem scan_complete_cost (csharp : Bool) (ell inputBits : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) (hr : residue.natAbs.size ≤ inputBits)
    (bounded : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits) :
    (scan csharp ell residue candidates).work ≤ scanBudget ell inputBits candidates.length := by
  induction candidates with
  | nil => simp [scan, scanBudget]
  | cons candidate rest ih =>
      have first := row_complete_cost csharp ell inputBits positive residue candidate hr
        (bounded candidate (by simp))
      have tail := ih (fun c hc => bounded c (by simp [hc]))
      unfold scanBudget at tail ⊢
      simp only [scan, List.length_cons, Nat.add_mul, Nat.one_mul]
      split <;> dsimp only <;> omega

theorem complete_cost (csharp : Bool) (ell inputBits : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) (hr : residue.natAbs.size ≤ inputBits)
    (bounded : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits) :
    (compute csharp ell residue candidates).work ≤ budget ell inputBits candidates.length := by
  have all : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits + ell.size :=
    fun c hc => (bounded c hc).trans (by omega)
  have norm := normalize_complete_cost false ell inputBits positive residue hr
  cases csharp
  · have run := scan_complete_cost false ell (inputBits + ell.size) positive
      (normalize false ell residue) candidates
      ((normalize_bits false ell positive residue).trans (by omega)) all
    change normalizeCost false ell residue + _ + 1 ≤ _
    unfold budget
    omega
  · have run := scan_complete_cost true ell (inputBits + ell.size) positive residue candidates
      (hr.trans (by omega)) all
    change (scan true ell residue candidates).work ≤ _
    unfold budget
    omega

theorem host_found_agreement (ell : Nat) (positive : 0 < ell)
    (residue : Int) (candidates : List Int) :
    (compute false ell residue candidates).found =
      (compute true ell residue candidates).found := by
  apply Bool.eq_iff_iff.mpr
  exact (compute_found false ell positive residue candidates).trans
    (compute_found true ell positive residue candidates).symm

end Cryptopals.SEAObservationMembershipWork
