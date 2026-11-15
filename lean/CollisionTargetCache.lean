import CollisionCacheRepresentation

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionTargetCache

variable {Value Key : Type} [DecidableEq Key]

def buildLast (table : Key → Option Value) (entries : List (Value × Key)) : Key → Option Value :=
  entries.foldl (fun current entry => CollisionCacheRepresentation.overwrite current entry.2 entry.1) table

theorem lookup_append (key : Key) (left right : List (Value × Key)) :
    FiniteCrossSearch.lookup key (left ++ right) =
      (FiniteCrossSearch.lookup key left).orElse (fun _ => FiniteCrossSearch.lookup key right) := by
  induction left with
  | nil => rfl
  | cons entry rest ih =>
      rcases entry with ⟨value, saved⟩
      by_cases equal : saved = key <;> simp [FiniteCrossSearch.lookup, equal, ih]

theorem built_last_lookup (table : Key → Option Value) (entries : List (Value × Key)) (key : Key) :
    buildLast table entries key =
      (FiniteCrossSearch.lookup key entries.reverse).orElse (fun _ => table key) := by
  induction entries generalizing table with
  | nil => rfl
  | cons entry rest ih =>
      change buildLast (CollisionCacheRepresentation.overwrite table entry.2 entry.1) rest key = _
      rw [ih, List.reverse_cons, lookup_append]
      rcases entry with ⟨value, saved⟩
      cases hit : FiniteCrossSearch.lookup key rest.reverse <;>
        by_cases equal : saved = key <;>
          simp [FiniteCrossSearch.lookup, CollisionCacheRepresentation.overwrite, equal]

theorem empty_last_lookup (entries : List (Value × Key)) (key : Key) :
    buildLast (fun _ => none) entries key = FiniteCrossSearch.lookup key entries.reverse := by
  rw [built_last_lookup]
  cases FiniteCrossSearch.lookup key entries.reverse <;> rfl

theorem last_lookup_member (entries : List (Value × Key)) (key : Key) (value : Value)
    (found : buildLast (fun _ => none) entries key = some value) : (value, key) ∈ entries := by
  rw [empty_last_lookup] at found
  exact List.mem_reverse.mp (FiniteCrossSearch.lookup_sound key entries.reverse value found)

theorem last_lookup_none (entries : List (Value × Key)) (key : Key) :
    buildLast (fun _ => none) entries key = none ↔ ∀ entry ∈ entries, entry.2 ≠ key := by
  rw [empty_last_lookup, FiniteCrossSearch.lookup_none]
  simp only [List.mem_reverse]

theorem indexed_last_lookup {State : Type} [DecidableEq State]
    (encode : State → Key) (injective : Function.Injective encode)
    (entries : List (Value × State)) (state : State) :
    buildLast (fun _ => none) (entries.map fun entry => (entry.1, encode entry.2)) (encode state) =
      FiniteCrossSearch.lookup state entries.reverse := by
  rw [empty_last_lookup, ← List.map_reverse]
  exact CollisionCacheRepresentation.indexed_lookup_equivalent encode injective entries.reverse state

end Cryptopals.CollisionTargetCache
