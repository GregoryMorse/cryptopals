import Mathlib.Data.Fintype.Card

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.FiniteCollisionSearch

variable {Input Output : Type} [DecidableEq Input] [DecidableEq Output]

/-- Cached output comparisons do not evaluate the compression function. -/
def priorMatch (current : Input) (output : Output) : List (Input × Output) → Option Input
  | [] => none
  | (earlier, saved) :: rest =>
      if earlier ≠ current ∧ saved = output then some earlier
      else priorMatch current output rest

theorem prior_match_sound (current : Input) (output : Output)
    (seen : List (Input × Output)) (earlier : Input)
    (found : priorMatch current output seen = some earlier) :
    earlier ≠ current ∧ (earlier, output) ∈ seen := by
  induction seen with
  | nil => simp [priorMatch] at found
  | cons entry rest ih =>
      rcases entry with ⟨value, saved⟩
      by_cases isMatch : value ≠ current ∧ saved = output
      · simp only [priorMatch, ite_eq_left isMatch, Option.some.injEq] at found
        subst value
        exact ⟨isMatch.1, by simp [isMatch.2]⟩
      · simp only [priorMatch, ite_eq_right isMatch] at found
        obtain ⟨different, member⟩ := ih found
        exact ⟨different, List.mem_cons_of_mem _ member⟩

theorem prior_match_none (current : Input) (output : Output)
    (seen : List (Input × Output)) :
    priorMatch current output seen = none ↔
      ∀ entry ∈ seen, entry.1 ≠ current → entry.2 ≠ output := by
  induction seen with
  | nil => simp [priorMatch]
  | cons entry rest ih =>
      rcases entry with ⟨value, saved⟩
      by_cases isMatch : value ≠ current ∧ saved = output
      · simp [priorMatch, isMatch]
      · simp only [priorMatch, ite_eq_right isMatch, ih, List.mem_cons, forall_eq_or_imp]
        exact ⟨fun tail => ⟨fun different equal => isMatch ⟨different, equal⟩, tail⟩,
          fun whole => whole.2⟩

structure Report (Input : Type) where
  collision : Option (Input × Input)
  calls : Nat
deriving Repr

/-- Each candidate causes one fresh evaluation; all earlier outputs are cached.
The history representation exposes the same first-collision observation as a
keyed table on duplicate-free candidate sequences. -/
def scan (compress : Input → Output) : List (Input × Output) → List Input → Report Input
  | _, [] => ⟨none, 0⟩
  | seen, current :: rest =>
      let output := compress current
      match priorMatch current output seen with
      | some earlier => ⟨some (earlier, current), 1⟩
      | none =>
          let following := scan compress ((current, output) :: seen) rest
          ⟨following.collision, following.calls + 1⟩

theorem scan_calls_bound (compress : Input → Output)
    (seen : List (Input × Output)) (candidates : List Input) :
    (scan compress seen candidates).calls ≤ candidates.length := by
  induction candidates generalizing seen with
  | nil => simp [scan]
  | cons current rest ih =>
      cases matched : priorMatch current (compress current) seen with
      | none => simpa [scan, matched] using Nat.add_le_add_right (ih ((current, compress current) :: seen)) 1
      | some earlier => simp [scan, matched]

theorem scan_failure_calls (compress : Input → Output)
    (seen : List (Input × Output)) (candidates : List Input)
    (failed : (scan compress seen candidates).collision = none) :
    (scan compress seen candidates).calls = candidates.length := by
  induction candidates generalizing seen with
  | nil => rfl
  | cons current rest ih =>
      cases matched : priorMatch current (compress current) seen with
      | none =>
          simp only [scan, matched] at failed ⊢
          rw [ih _ failed]
          rfl
      | some earlier => simp [scan, matched] at failed

theorem scan_sound (compress : Input → Output)
    (seen : List (Input × Output)) (candidates : List Input)
    (valid : ∀ entry ∈ seen, compress entry.1 = entry.2)
    (left right : Input)
    (found : (scan compress seen candidates).collision = some (left, right)) :
    left ≠ right ∧ compress left = compress right ∧
      (left ∈ seen.map Prod.fst ∨ left ∈ candidates) ∧ right ∈ candidates := by
  induction candidates generalizing seen with
  | nil => simp [scan] at found
  | cons current rest ih =>
      cases matched : priorMatch current (compress current) seen with
      | some earlier =>
          simp only [scan, matched, Option.some.injEq, Prod.mk.injEq] at found
          rcases found with ⟨firstEqual, secondEqual⟩
          subst left
          subst right
          obtain ⟨different, member⟩ := prior_match_sound current (compress current) seen earlier matched
          exact ⟨different, valid _ member, Or.inl (List.mem_map.mpr ⟨_, member, rfl⟩), by simp⟩
      | none =>
          have nextValid : ∀ entry ∈ (current, compress current) :: seen,
              compress entry.1 = entry.2 := by
            intro entry member
            rcases List.mem_cons.mp member with rfl | previous
            · rfl
            · exact valid entry previous
          have nextFound : (scan compress ((current, compress current) :: seen) rest).collision =
              some (left, right) := by simpa [scan, matched] using found
          obtain ⟨different, equal, origin, member⟩ := ih _ nextValid nextFound
          refine ⟨different, equal, ?_, List.mem_cons_of_mem _ member⟩
          rcases origin with cached | later
          · simp only [List.map_cons, List.mem_cons] at cached
            rcases cached with rfl | earlier
            · exact Or.inr (by simp)
            · exact Or.inl earlier
          · exact Or.inr (List.mem_cons_of_mem _ later)

theorem failed_avoids_cache (compress : Input → Output)
    (seen : List (Input × Output)) (candidates : List Input)
    (failed : (scan compress seen candidates).collision = none) :
    ∀ current ∈ candidates, ∀ entry ∈ seen,
      entry.1 ≠ current → entry.2 ≠ compress current := by
  induction candidates generalizing seen with
  | nil => simp
  | cons current rest ih =>
      cases matched : priorMatch current (compress current) seen with
      | some earlier => simp [scan, matched] at failed
      | none =>
          have tailFailed : (scan compress ((current, compress current) :: seen) rest).collision = none := by
            simpa [scan, matched] using failed
          intro value member entry cached different
          rcases List.mem_cons.mp member with rfl | later
          · exact (prior_match_none value (compress value) seen).mp matched entry cached different
          · exact ih _ tailFailed value later entry (List.mem_cons_of_mem _ cached) different

theorem failed_injective (compress : Input → Output)
    (seen : List (Input × Output)) (candidates : List Input)
    (failed : (scan compress seen candidates).collision = none) :
    ∀ left ∈ candidates, ∀ right ∈ candidates,
      compress left = compress right → left = right := by
  induction candidates generalizing seen with
  | nil => simp
  | cons current rest ih =>
      cases matched : priorMatch current (compress current) seen with
      | some earlier => simp [scan, matched] at failed
      | none =>
          have tailFailed : (scan compress ((current, compress current) :: seen) rest).collision = none := by
            simpa [scan, matched] using failed
          intro left leftIn right rightIn equal
          rcases List.mem_cons.mp leftIn with rfl | leftLater
          · rcases List.mem_cons.mp rightIn with rfl | rightLater
            · rfl
            · by_contra different
              exact failed_avoids_cache compress _ _ tailFailed right rightLater
                (left, compress left) (by simp) different equal
          · rcases List.mem_cons.mp rightIn with rfl | rightLater
            · by_contra different
              exact failed_avoids_cache compress _ _ tailFailed left leftLater
                (right, compress right) (by simp) (Ne.symm different) equal.symm
            · exact ih _ tailFailed left leftLater right rightLater equal

theorem complete_failure_iff (compress : Input → Output) (candidates : List Input) :
    (scan compress [] candidates).collision = none ↔
      ∀ left ∈ candidates, ∀ right ∈ candidates,
        compress left = compress right → left = right := by
  constructor
  · exact failed_injective compress [] candidates
  · intro injective
    cases found : (scan compress [] candidates).collision with
    | none => rfl
    | some pair =>
        rcases pair with ⟨left, right⟩
        obtain ⟨different, equal, origin, member⟩ := scan_sound compress [] candidates (by simp) left right found
        have leftIn : left ∈ candidates := by simpa using origin
        exact False.elim (different (injective left leftIn right member equal))

omit [DecidableEq Input] [DecidableEq Output] in
theorem map_nodup_of_injective (compress : Input → Output) (candidates : List Input)
    (distinct : candidates.Nodup)
    (injective : ∀ left ∈ candidates, ∀ right ∈ candidates,
      compress left = compress right → left = right) :
    (candidates.map compress).Nodup := by
  induction candidates with
  | nil => simp
  | cons current rest ih =>
      obtain ⟨absent, tailDistinct⟩ := List.nodup_cons.mp distinct
      apply List.nodup_cons.mpr
      constructor
      · intro member
        obtain ⟨other, otherIn, equal⟩ := List.mem_map.mp member
        have same := injective other (by simp [otherIn]) current (by simp) equal
        exact absent (same ▸ otherIn)
      · exact ih tailDistinct (fun left leftIn right rightIn =>
          injective left (by simp [leftIn]) right (by simp [rightIn]))

theorem pigeonhole_completion [Fintype Output] (compress : Input → Output)
    (candidates : List Input) (distinct : candidates.Nodup)
    (enough : Fintype.card Output < candidates.length) :
    ∃ pair, (scan compress [] candidates).collision = some pair ∧
      (scan compress [] candidates).calls ≤ candidates.length := by
  cases found : (scan compress [] candidates).collision with
  | some pair => exact ⟨pair, rfl, scan_calls_bound compress [] candidates⟩
  | none =>
      have unique := map_nodup_of_injective compress candidates distinct
        (failed_injective compress [] candidates found)
      have bound := List.Nodup.length_le_card unique
      simp only [List.length_map] at bound
      omega

end Cryptopals.FiniteCollisionSearch
