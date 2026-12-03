import GCM65OracleCacheWork65

set_option autoImplicit false

/-! A list cache matching the optional host reference routes. The lookup
returns the correct value even after eviction, for every effect function
and every query sequence. This does not model a platform dictionary. -/
namespace Cryptopals.GCM65ManualCacheSemantics65

abbrev Entry := Nat × Nat

def lookup : List Entry -> Nat -> Option Nat
  | [], _ => none
  | (stored, value) :: rest, key =>
      if stored = key then some value else lookup rest key

def Sound (effect : Nat -> Nat) (cache : List Entry) : Prop :=
  forall entry, entry ∈ cache -> entry.2 = effect entry.1

theorem lookup_sound (effect : Nat -> Nat) (cache : List Entry)
    (key value : Nat) (sound : Sound effect cache)
    (found : lookup cache key = some value) :
    value = effect key := by
  induction cache with
  | nil => simp [lookup] at found
  | cons entry rest ih =>
      rcases entry with ⟨stored, storedValue⟩
      by_cases same : stored = key
      . have headSound : storedValue = effect stored :=
          sound (stored, storedValue) (by simp)
        have storedEq : storedValue = value := by
          simpa [lookup, same] using found
        calc
          value = storedValue := storedEq.symm
          _ = effect stored := headSound
          _ = effect key := congrArg effect same
      . have restSound : Sound effect rest := by
          intro item member
          exact sound item (by simp [member])
        apply ih restSound
        simpa [lookup, same] using found

def insert (cache : List Entry) (key value : Nat) : List Entry :=
  if cache.length < 256 then cache ++ [(key, value)] else [(key, value)]

theorem insert_length (cache : List Entry) (key value : Nat) :
    (insert cache key value).length <= 256 := by
  unfold insert
  split
  . simp_all
  . simp

theorem insert_sound (effect : Nat -> Nat) (cache : List Entry)
    (key : Nat) (sound : Sound effect cache) :
    Sound effect (insert cache key (effect key)) := by
  intro entry member
  unfold insert at member
  split at member
  . simp only [List.mem_append, List.mem_singleton] at member
    rcases member with old | fresh
    . exact sound entry old
    . subst entry
      rfl
  . have exactEntry : entry = (key, effect key) := by simpa using member
    cases exactEntry
    rfl

def query (effect : Nat -> Nat) (cache : List Entry)
    (key : Nat) : Nat × List Entry :=
  match lookup cache key with
  | some value => (value, cache)
  | none => (effect key, insert cache key (effect key))

theorem query_result (effect : Nat -> Nat) (cache : List Entry)
    (key : Nat) (sound : Sound effect cache) :
    (query effect cache key).1 = effect key := by
  cases found : lookup cache key with
  | none => simp [query, found]
  | some value =>
      simpa [query, found] using lookup_sound effect cache key value sound found

theorem query_sound (effect : Nat -> Nat) (cache : List Entry)
    (key : Nat) (sound : Sound effect cache) :
    Sound effect (query effect cache key).2 := by
  cases found : lookup cache key with
  | none => simpa [query, found] using insert_sound effect cache key sound
  | some value => simpa [query, found] using sound

theorem query_length (effect : Nat -> Nat) (cache : List Entry)
    (key : Nat) (bounded : cache.length <= 256) :
    (query effect cache key).2.length <= 256 := by
  cases found : lookup cache key with
  | none => simpa [query, found] using insert_length cache key (effect key)
  | some value => simpa [query, found] using bounded

def run (effect : Nat -> Nat) :
    List Nat -> List Entry -> List Nat × List Entry
  | [], cache => ([], cache)
  | key :: rest, cache =>
      let answer := query effect cache key
      let tail := run effect rest answer.2
      (answer.1 :: tail.1, tail.2)

theorem run_correct (effect : Nat -> Nat) (keys : List Nat)
    (cache : List Entry) (sound : Sound effect cache)
    (bounded : cache.length <= 256) :
    (run effect keys cache).1 = keys.map effect ∧
    Sound effect (run effect keys cache).2 ∧
    (run effect keys cache).2.length <= 256 := by
  induction keys generalizing cache with
  | nil =>
      change ([] : List Nat) = [] /\ Sound effect cache /\ cache.length <= 256
      exact ⟨rfl, sound, bounded⟩
  | cons key rest ih =>
      have headValue := query_result effect cache key sound
      have nextSound := query_sound effect cache key sound
      have nextBound := query_length effect cache key bounded
      have tail := ih (query effect cache key).2 nextSound nextBound
      simp only [run, List.map_cons]
      exact ⟨by rw [headValue, tail.1], tail.2.1, tail.2.2⟩

theorem empty_run_correct (effect : Nat -> Nat) (keys : List Nat) :
    (run effect keys []).1 = keys.map effect ∧
    (run effect keys []).2.length <= 256 := by
  have sound : Sound effect [] := by intro entry member; cases member
  have result := run_correct effect keys [] sound (by decide)
  exact ⟨result.1, result.2.2⟩

end Cryptopals.GCM65ManualCacheSemantics65
