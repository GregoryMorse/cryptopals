import GCM65LowbitWork65
import GCM65RankDescent65

set_option autoImplicit false

namespace Cryptopals.GCM65CallbackWork65

open Cryptopals.GCM65LowbitWork65
open Cryptopals.GCM65RankDescent65

/-- Source-shaped Boolean query trace: the rank callback is invoked only
after the victim accepts a candidate tweak. -/
def acceptedTweaks : List (BitVec 2176 × Bool) → List (BitVec 2176)
  | [] => []
  | (tweak, accepted) :: rest =>
      if accepted then tweak :: acceptedTweaks rest else acceptedTweaks rest

theorem accepted_tweaks_le_queries (queries : List (BitVec 2176 × Bool)) :
    (acceptedTweaks queries).length ≤ queries.length := by
  induction queries with
  | nil => simp [acceptedTweaks]
  | cons query rest ih =>
      rcases query with ⟨tweak, accepted⟩
      cases accepted <;> simp [acceptedTweaks] <;> omega

/-- A selected edit bit XORs 128 map rows in both host routes. -/
def mapRowXorVisits (tweaks : List (BitVec 2176)) : Nat :=
  (tweaks.map (fun tweak => 128 * lowbitSteps tweak)).sum

theorem map_row_xor_visits_le_count (tweaks : List (BitVec 2176)) :
    mapRowXorVisits tweaks ≤ 278528 * tweaks.length := by
  induction tweaks with
  | nil => simp [mapRowXorVisits]
  | cons tweak rest ih =>
      have selected := source_delta_steps_cap tweak
      simp only [mapRowXorVisits, List.map_cons, List.sum_cons,
        List.length_cons] at *
      omega

theorem accepted_map_row_xor_visit_cap
    (queries : List (BitVec 2176 × Bool))
    (queryCount : queries.length ≤ 16646020) :
    mapRowXorVisits (acceptedTweaks queries) ≤ 4636382658560 := by
  have acceptedCount := accepted_tweaks_le_queries queries
  have visits := map_row_xor_visits_le_count (acceptedTweaks queries)
  omega

/-- Full accepted-query fallback subtotal for the 128-bit XORs in edit-map
assembly and mutable-basis rank reduction. A rank callback may happen at
most once per accepted Boolean query; every inspected row has 128 bits. -/
theorem accepted_callback_xor_bit_cap
    (queries : List (BitVec 2176 × Bool)) (checks : List (List Nat))
    (queryCount : queries.length ≤ 16646020)
    (checkCount : checks.length ≤ (acceptedTweaks queries).length)
    (bounded : ∀ rows ∈ checks, ∀ row ∈ rows, row < 2 ^ 128)
    (rowCount : ∀ rows ∈ checks, rows.length ≤ 256) :
    128 * mapRowXorVisits (acceptedTweaks queries) +
      128 * batchVisits checks ≤ 663275448565760 := by
  have mapCap := accepted_map_row_xor_visit_cap queries queryCount
  have acceptedCount := accepted_tweaks_le_queries queries
  have rankCap := batch_visits_query_cap checks bounded rowCount (by omega)
  omega

end Cryptopals.GCM65CallbackWork65
