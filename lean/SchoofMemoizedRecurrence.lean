import Mathlib.Data.List.Lookmap
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! A depth-first memoized recurrence with the hosts' lookup, child visits,
insertion and early return. The specification is used only in the theorem;
neither the evaluator nor its cache receives a mathematical answer oracle. -/
namespace Cryptopals.SchoofMemoizedRecurrence

abbrev Cache (V : Type) := List (Nat × V)

def Valid {V : Type} (spec : Nat → V) (cache : Cache V) : Prop :=
  ∀ n value, cache.lookup n = some value → value = spec n

theorem empty_valid {V : Type} (spec : Nat → V) : Valid spec [] := by
  intro n value found
  simp at found

theorem insert_valid {V : Type} (spec : Nat → V) (cache : Cache V)
    (valid : Valid spec cache) (n : Nat) :
    Valid spec ((n, spec n) :: cache) := by
  intro index value found
  by_cases same : n = index
  · subst index
    simpa using found.symm
  · have different : index ≠ n := Ne.symm same
    exact valid index value (by
      simpa only [List.lookup_cons, beq_eq_false_iff_ne.mpr different] using found)

def children {V : Type} (run : Nat → Cache V → Option (V × Cache V)) :
    List Nat → Cache V → Option (List V × Cache V)
  | [], cache => some ([], cache)
  | index :: rest, cache => do
      let (value, after) ← run index cache
      let (values, final) ← children run rest after
      some (value :: values, final)

theorem children_correct {V : Type} (spec : Nat → V)
    (run : Nat → Cache V → Option (V × Cache V)) (indices : List Nat)
    (law : ∀ n ∈ indices, ∀ cache, Valid spec cache →
      ∃ final, run n cache = some (spec n, final) ∧ Valid spec final)
    (cache : Cache V) (valid : Valid spec cache) :
    ∃ final, children run indices cache = some (indices.map spec, final) ∧
      Valid spec final := by
  induction indices generalizing cache with
  | nil => exact ⟨cache, rfl, valid⟩
  | cons first rest ih =>
      obtain ⟨after, returned, afterValid⟩ := law first (by simp) cache valid
      obtain ⟨final, tail, finalValid⟩ := ih
        (fun n member => law n (by simp [member])) after afterValid
      exact ⟨final, by simp [children, returned, tail],
        finalValid⟩

def evaluate {V : Type} (dependencies : Nat → List Nat)
    (assemble : Nat → List V → Option V) :
    Nat → Nat → Cache V → Option (V × Cache V)
  | 0, _, _ => none
  | fuel + 1, n, cache =>
      match cache.lookup n with
      | some value => some (value, cache)
      | none => do
          let (values, after) ← children
            (fun index => evaluate dependencies assemble fuel index)
            (dependencies n) cache
          let value ← assemble n values
          some (value, (n, value) :: after)

theorem evaluate_correct {V : Type} (dependencies : Nat → List Nat)
    (assemble : Nat → List V → Option V) (spec : Nat → V)
    (descending : ∀ n child, child ∈ dependencies n → child < n)
    (assembly : ∀ n, assemble n ((dependencies n).map spec) = some (spec n))
    (fuel n : Nat) (enough : n < fuel) (cache : Cache V)
    (valid : Valid spec cache) :
    ∃ final, evaluate dependencies assemble fuel n cache = some (spec n, final) ∧
      Valid spec final := by
  induction fuel generalizing n cache with
  | zero => omega
  | succ fuel ih =>
      cases hit : cache.lookup n with
      | some value =>
          have same := valid n value hit
          subst value
          exact ⟨cache, by simp only [evaluate, hit], valid⟩
      | none =>
          obtain ⟨after, returned, afterValid⟩ := children_correct spec
            (fun index => evaluate dependencies assemble fuel index)
            (dependencies n) (fun index member state stateValid =>
              ih index (by have := descending n index member; omega)
                state stateValid) cache valid
          exact ⟨(n, spec n) :: after,
            by simp [evaluate, hit, returned, assembly],
            insert_valid spec after afterValid n⟩

end Cryptopals.SchoofMemoizedRecurrence
