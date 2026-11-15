import CollisionByteMessages

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionGeneratedSearch

variable {Input Output : Type} [DecidableEq Input] [DecidableEq Output]

def scan (output : Input → Output) (encode : Output → Nat) (candidates : List Input) :=
  CollisionSourceSearch.nativeSameScan output encode (fun _ => none) candidates

theorem scan_projection (output : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (candidates : List Input) (distinct : candidates.Nodup) :
    CollisionSourceSearch.project (scan output encode candidates) =
      FiniteCollisionSearch.scan output [] candidates := by
  rw [scan, CollisionSourceSearch.native_same_scan_projection,
    CollisionSourceSearch.empty_indexed_same_equivalent encode injective output candidates distinct]

theorem scan_bound (output : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (candidates : List Input) (distinct : candidates.Nodup) :
    (scan output encode candidates).calls ≤ candidates.length := by
  have projection := congrArg FiniteCollisionSearch.Report.calls
    (scan_projection output encode injective candidates distinct)
  change (scan output encode candidates).calls = _ at projection
  rw [projection]
  exact FiniteCollisionSearch.scan_calls_bound output [] candidates

theorem scan_sound (output : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (candidates : List Input) (distinct : candidates.Nodup)
    (left right : Input) (common : Output)
    (found : (scan output encode candidates).hit = some (left, right, common)) :
    left ≠ right ∧ left ∈ candidates ∧ right ∈ candidates ∧ output left = common ∧ output right = common := by
  have projection := congrArg FiniteCollisionSearch.Report.collision
    (scan_projection output encode injective candidates distinct)
  have pairFound : (FiniteCollisionSearch.scan output [] candidates).collision = some (left, right) := by
    rw [← projection]
    simp [CollisionSourceSearch.project, found]
  obtain ⟨different, equal, origin, rightIn⟩ :=
    FiniteCollisionSearch.scan_sound output [] candidates (by simp) left right pairFound
  have rightOutput := CollisionSourceSearch.native_hit_output output encode (fun _ => none)
    candidates left right common found
  exact ⟨different, by simpa using origin, rightIn, equal.trans rightOutput, rightOutput⟩

theorem scan_total [Fintype Output] (output : Input → Output) (encode : Output → Nat)
    (injective : Function.Injective encode) (candidates : List Input) (distinct : candidates.Nodup)
    (enough : Fintype.card Output < candidates.length) :
    ∃ triple, (scan output encode candidates).hit = some triple := by
  obtain ⟨pair, found, _⟩ := FiniteCollisionSearch.pigeonhole_completion output candidates distinct enough
  have projection := congrArg FiniteCollisionSearch.Report.collision
    (scan_projection output encode injective candidates distinct)
  cases hit : (scan output encode candidates).hit with
  | some triple => exact ⟨triple, rfl⟩
  | none => simp [CollisionSourceSearch.project, hit, found] at projection

end Cryptopals.CollisionGeneratedSearch
