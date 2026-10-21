import Solution6_47
import Solution6_41

set_option autoImplicit false

namespace Cryptopals.CompletePaddingOracle
open Cryptopals.PaddingIntervals Cryptopals.RSABlinding

def ContainsAny (intervals : List Interval) (message : Int) : Prop :=
  ∃ interval ∈ intervals, Contains interval message

theorem refinement_union_preserves (intervals : List Interval) (message multiplier quotient modulus b : Int)
    (positive : 0 < multiplier) (inside : ContainsAny intervals message)
    (accepted : 2 * b ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus < 3 * b) :
    ContainsAny (intervals.map (fun interval => refineRange interval multiplier quotient modulus b)) message := by
  rcases inside with ⟨interval, member, contained⟩
  exact ⟨refineRange interval multiplier quotient modulus b,
    List.mem_map.mpr ⟨interval, member, rfl⟩,
    refinement_preserves _ _ _ _ _ _ positive contained accepted⟩

theorem merge_adjacent_exact (a b c d message : Int) (ordered : a ≤ c) (touching : c ≤ b + 1) :
    Contains (a, max b d) message ↔ Contains (a, b) message ∨ Contains (c, d) message := by
  simp only [Contains, Int.max_def]
  split <;> omega

theorem discard_empty_interval (interval : Interval) (message : Int) (empty : interval.2 < interval.1) :
    ¬ Contains interval message := by unfold Contains; omega

theorem singleton_union_recovers (value message : Int) (inside : ContainsAny [(value, value)] message) :
    message = value := by
  rcases inside with ⟨interval, member, contained⟩
  have equal : interval = (value, value) := by simpa using member
  subst interval
  exact singleton_recovers _ _ contained

theorem remove_initial_blinding (message multiplier inverse modulus : Nat)
    (inside : message < modulus) (unit : multiplier * inverse % modulus = 1) :
    (message * multiplier % modulus) * inverse % modulus = message := by
  rw [inverse_unblinds _ _ _ _ unit, Nat.mod_eq_of_lt inside]

theorem convex_hull_includes_false_candidate :
    Contains ((0 : Int), 2) 1 ∧ ¬ ContainsAny [(0, 0), (2, 2)] 1 := by
  simp [Contains, ContainsAny]

def run : IO Unit := IO.println "Complete padding oracle: retain interval unions, merge safely, then undo blinding"
end Cryptopals.CompletePaddingOracle
