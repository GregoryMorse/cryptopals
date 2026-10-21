import Solution3_21
import FiniteSearch

/-! Inclusive recent timestamp search; output collisions are retained. -/
namespace Cryptopals.TimestampSeed
open Cryptopals.MersenneTwister Cryptopals.FiniteSearch

def candidates (now window : Nat) : List Nat :=
  (List.range (min window now + 1)).map fun age => now - age

theorem candidate_bounds (now window seed : Nat) :
    seed ∈ candidates now window ↔ now - window ≤ seed ∧ seed ≤ now := by
  simp only [candidates, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨age, inside, rfl⟩
    omega
  · intro bounds
    refine ⟨now - seed, ?_, ?_⟩ <;> omega

def firstOutput (seed : Nat) : Word :=
  (outputs (seeded (BitVec.ofNat 32 seed)) 1).headD 0

def recover (output : Word) (now window : Nat) : List Nat :=
  matching firstOutput output (candidates now window)

theorem recovered_seed_iff (output : Word) (now window seed : Nat) :
    seed ∈ recover output now window ↔
      (now - window ≤ seed ∧ seed ≤ now) ∧ firstOutput seed = output := by
  rw [recover, mem_matching, candidate_bounds]

theorem timestamp_search_complete (seed now window : Nat)
    (recent : now - window ≤ seed ∧ seed ≤ now) :
    seed ∈ recover (firstOutput seed) now window := by
  rw [recovered_seed_iff]
  exact ⟨recent, rfl⟩

theorem timestamp_search_sound (output : Word) (now window seed : Nat)
    (found : seed ∈ recover output now window) : firstOutput seed = output :=
  ((recovered_seed_iff output now window seed).mp found).2

theorem colliding_seeds_both_reported (first second now window : Nat)
    (firstRecent : now - window ≤ first ∧ first ≤ now)
    (secondRecent : now - window ≤ second ∧ second ≤ now)
    (sameOutput : firstOutput first = firstOutput second) :
    first ∈ recover (firstOutput first) now window ∧
      second ∈ recover (firstOutput first) now window := by
  constructor
  · exact timestamp_search_complete first now window firstRecent
  · rw [recovered_seed_iff]
    exact ⟨secondRecent, sameOutput.symm⟩

theorem one_output_cannot_identify_both (first second : Nat)
    (different : first ≠ second)
    (sameOutput : firstOutput first = firstOutput second)
    (decoder : Word → Nat) :
    decoder (firstOutput first) ≠ first ∨
      decoder (firstOutput second) ≠ second := by
  by_cases correctFirst : decoder (firstOutput first) = first
  · right
    rw [← sameOutput, correctFirst]
    exact different
  · exact Or.inl correctFirst

theorem simulated_delays_in_window (start before after : Nat)
    (lowBefore : 40 ≤ before) (highBefore : before ≤ 1000)
    (lowAfter : 40 ≤ after) (highAfter : after ≤ 1000) :
    start + before ∈ candidates (start + before + after) 1000 := by
  rw [candidate_bounds]
  omega

def run : IO Unit :=
  IO.println s!"Recent timestamp candidates: {(candidates 100 3).length}"

end Cryptopals.TimestampSeed
