import Std

/-! Bounded exhaustive search reports collisions rather than assuming uniqueness. -/
namespace Cryptopals.FiniteSearch

def matching [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) : List Seed :=
  candidates.filter fun seed => decide (model seed = observed)

theorem mem_matching [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) (seed : Seed) :
    seed ∈ matching model observed candidates ↔ seed ∈ candidates ∧ model seed = observed := by
  simp [matching]

theorem matching_sound [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) (seed : Seed)
    (found : seed ∈ matching model observed candidates) : model seed = observed :=
  ((mem_matching model observed candidates seed).mp found).2

theorem matching_complete [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) (seed : Seed)
    (inside : seed ∈ candidates) (agrees : model seed = observed) :
    seed ∈ matching model observed candidates :=
  (mem_matching model observed candidates seed).mpr ⟨inside, agrees⟩

theorem first_match_sound [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) (seed : Seed)
    (found : (matching model observed candidates).head? = some seed) :
    seed ∈ candidates ∧ model seed = observed := by
  have member : seed ∈ matching model observed candidates := by
    cases entries : matching model observed candidates with
    | nil => simp [entries] at found
    | cons first rest =>
        simp only [entries, List.head?_cons, Option.some.injEq] at found
        subst seed
        simp
  exact (mem_matching model observed candidates seed).mp member

theorem unique_first_match [DecidableEq Observation] (model : Seed → Observation)
    (observed : Observation) (candidates : List Seed) (secret : Seed)
    (inside : secret ∈ candidates) (agrees : model secret = observed)
    (unique : ∀ seed, seed ∈ candidates → model seed = observed → seed = secret) :
    (matching model observed candidates).head? = some secret := by
  have member := matching_complete model observed candidates secret inside agrees
  cases entries : matching model observed candidates with
  | nil => simp [entries] at member
  | cons first rest =>
      have firstMember : first ∈ matching model observed candidates := by simp [entries]
      have properties := (mem_matching model observed candidates first).mp firstMember
      have same := unique first properties.1 properties.2
      simp [same]

end Cryptopals.FiniteSearch
