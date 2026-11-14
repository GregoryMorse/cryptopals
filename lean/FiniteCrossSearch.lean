import Std

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.FiniteCrossSearch

variable {Left Right Output : Type} [DecidableEq Output]

def lookup (output : Output) : List (Left × Output) → Option Left
  | [] => none
  | (value, saved) :: rest =>
      if saved = output then some value else lookup output rest

theorem lookup_sound (output : Output) (seen : List (Left × Output)) (value : Left)
    (found : lookup output seen = some value) : (value, output) ∈ seen := by
  induction seen with
  | nil => simp [lookup] at found
  | cons entry rest ih =>
      rcases entry with ⟨earlier, saved⟩
      by_cases equal : saved = output
      · simp only [lookup, ite_eq_left equal, Option.some.injEq] at found
        subst earlier
        simp [equal]
      · simp only [lookup, ite_eq_right equal] at found
        exact List.mem_cons_of_mem _ (ih found)

theorem lookup_none (output : Output) (seen : List (Left × Output)) :
    lookup output seen = none ↔ ∀ entry ∈ seen, entry.2 ≠ output := by
  induction seen with
  | nil => simp [lookup]
  | cons entry rest ih =>
      rcases entry with ⟨earlier, saved⟩
      by_cases equal : saved = output
      · simp [lookup, equal]
      · simp [lookup, equal, ih]

structure Report (Left Right : Type) where
  hit : Option (Left × Right)
  calls : Nat
deriving Repr

/-- The left outputs are already cached. One right-map call is made per trial. -/
def scan (rightMap : Right → Output) (cache : List (Left × Output)) :
    List Right → Report Left Right
  | [] => ⟨none, 0⟩
  | current :: rest =>
      match lookup (rightMap current) cache with
      | some earlier => ⟨some (earlier, current), 1⟩
      | none =>
          let following := scan rightMap cache rest
          ⟨following.hit, following.calls + 1⟩

theorem scan_calls_bound (rightMap : Right → Output) (cache : List (Left × Output))
    (candidates : List Right) : (scan rightMap cache candidates).calls ≤ candidates.length := by
  induction candidates with
  | nil => simp [scan]
  | cons current rest ih =>
      cases matched : lookup (rightMap current) cache with
      | none => simpa [scan, matched] using Nat.add_le_add_right ih 1
      | some earlier => simp [scan, matched]

theorem scan_failure_calls (rightMap : Right → Output) (cache : List (Left × Output))
    (candidates : List Right) (failed : (scan rightMap cache candidates).hit = none) :
    (scan rightMap cache candidates).calls = candidates.length := by
  induction candidates with
  | nil => rfl
  | cons current rest ih =>
      cases matched : lookup (rightMap current) cache with
      | none =>
          simp only [scan, matched] at failed ⊢
          rw [ih failed]
          rfl
      | some earlier => simp [scan, matched] at failed

theorem scan_sound (rightMap : Right → Output) (cache : List (Left × Output))
    (candidates : List Right) (left : Left) (right : Right)
    (found : (scan rightMap cache candidates).hit = some (left, right)) :
    (left, rightMap right) ∈ cache ∧ right ∈ candidates := by
  induction candidates with
  | nil => simp [scan] at found
  | cons current rest ih =>
      cases matched : lookup (rightMap current) cache with
      | some earlier =>
          simp only [scan, matched, Option.some.injEq, Prod.mk.injEq] at found
          rcases found with ⟨firstEqual, secondEqual⟩
          subst left
          subst right
          exact ⟨lookup_sound _ _ _ matched, by simp⟩
      | none =>
          have tailFound : (scan rightMap cache rest).hit = some (left, right) := by
            simpa [scan, matched] using found
          obtain ⟨cached, member⟩ := ih tailFound
          exact ⟨cached, List.mem_cons_of_mem _ member⟩

theorem scan_failure_iff (rightMap : Right → Output) (cache : List (Left × Output))
    (candidates : List Right) :
    (scan rightMap cache candidates).hit = none ↔
      ∀ right ∈ candidates, ∀ entry ∈ cache, entry.2 ≠ rightMap right := by
  induction candidates with
  | nil => simp [scan]
  | cons current rest ih =>
      cases matched : lookup (rightMap current) cache with
      | some earlier =>
          have member := lookup_sound _ _ _ matched
          constructor
          · simp [scan, matched]
          · intro impossible
            exact False.elim (impossible current (by simp) _ member rfl)
      | none =>
          have headSafe := (lookup_none _ _).mp matched
          simp only [scan, matched, ih, List.mem_cons, forall_eq_or_imp]
          exact ⟨fun tail => ⟨headSafe, tail⟩, fun whole => whole.2⟩

def search (leftMap : Left → Output) (rightMap : Right → Output)
    (lefts : List Left) (rights : List Right) : Report Left Right :=
  let result := scan rightMap (lefts.map fun left => (left, leftMap left)) rights
  ⟨result.hit, lefts.length + result.calls⟩

theorem search_calls_bound (leftMap : Left → Output) (rightMap : Right → Output)
    (lefts : List Left) (rights : List Right) :
    (search leftMap rightMap lefts rights).calls ≤ lefts.length + rights.length :=
  Nat.add_le_add_left (scan_calls_bound rightMap _ rights) lefts.length

theorem search_sound (leftMap : Left → Output) (rightMap : Right → Output)
    (lefts : List Left) (rights : List Right) (left : Left) (right : Right)
    (found : (search leftMap rightMap lefts rights).hit = some (left, right)) :
    left ∈ lefts ∧ right ∈ rights ∧ leftMap left = rightMap right := by
  obtain ⟨member, rightIn⟩ := scan_sound rightMap _ rights left right found
  obtain ⟨original, originalIn, equal⟩ := List.mem_map.mp member
  have firstEqual := congrArg Prod.fst equal
  have secondEqual := congrArg Prod.snd equal
  dsimp at firstEqual secondEqual
  subst original
  exact ⟨originalIn, rightIn, secondEqual⟩

theorem search_failure_iff (leftMap : Left → Output) (rightMap : Right → Output)
    (lefts : List Left) (rights : List Right) :
    (search leftMap rightMap lefts rights).hit = none ↔
      ∀ left ∈ lefts, ∀ right ∈ rights, leftMap left ≠ rightMap right := by
  change (scan rightMap (lefts.map fun left => (left, leftMap left)) rights).hit = none ↔ _
  rw [scan_failure_iff]
  constructor
  · intro separate left leftIn right rightIn
    exact separate right rightIn _ (List.mem_map.mpr ⟨left, leftIn, rfl⟩)
  · intro separate right rightIn entry member
    obtain ⟨left, leftIn, rfl⟩ := List.mem_map.mp member
    exact separate left leftIn right rightIn

theorem search_completes_on_intersection (leftMap : Left → Output) (rightMap : Right → Output)
    (lefts : List Left) (rights : List Right)
    (intersection : ∃ left ∈ lefts, ∃ right ∈ rights, leftMap left = rightMap right) :
    ∃ pair, (search leftMap rightMap lefts rights).hit = some pair := by
  cases found : (search leftMap rightMap lefts rights).hit with
  | some pair => exact ⟨pair, rfl⟩
  | none =>
      obtain ⟨left, leftIn, right, rightIn, equal⟩ := intersection
      exact False.elim ((search_failure_iff leftMap rightMap lefts rights).mp found
        left leftIn right rightIn equal)

theorem bridge_failure_iff (compress : Right → Output) (targets : List Output)
    (candidates : List Right) :
    (scan compress (targets.map fun target => (target, target)) candidates).hit = none ↔
      ∀ candidate ∈ candidates, compress candidate ∉ targets := by
  rw [scan_failure_iff]
  constructor
  · intro separate candidate member targetIn
    exact separate candidate member _ (List.mem_map.mpr ⟨compress candidate, targetIn, rfl⟩) rfl
  · intro absent candidate member entry cached equal
    obtain ⟨target, targetIn, rfl⟩ := List.mem_map.mp cached
    exact absent candidate member (equal ▸ targetIn)

theorem disjoint_images_can_exhaust :
    (search (fun _ : Unit => false) (fun _ : Unit => true) [()] [()]).hit = none := by
  decide +kernel

end Cryptopals.FiniteCrossSearch
