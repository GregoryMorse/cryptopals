import Solution7_52
import Mathlib.Data.List.Nodup

set_option autoImplicit false

namespace Cryptopals.JouxFull

variable {State Block : Type}

def paths : List (Block × Block) → List (List Block)
  | [] => [[]]
  | (left, right) :: rest =>
      (paths rest).map (left :: ·) ++ (paths rest).map (right :: ·)

def validPairs (compress : State → Block → State) : State → List (Block × Block) → Prop
  | _, [] => True
  | state, (left, right) :: rest =>
      compress state left = compress state right ∧
        validPairs compress (compress state left) rest

def finalState (compress : State → Block → State) (state : State) :
    List (Block × Block) → State
  | [] => state
  | (left, _) :: rest => finalState compress (compress state left) rest

theorem paths_count (pairs : List (Block × Block)) :
    (paths pairs).length = 2 ^ pairs.length := by
  induction pairs with
  | nil => rfl
  | cons pair rest ih =>
      cases pair with
      | mk left right =>
          simp [paths, ih]
          omega

theorem paths_nodup (pairs : List (Block × Block))
    (different : ∀ pair ∈ pairs, pair.1 ≠ pair.2) :
    (paths pairs).Nodup := by
  induction pairs with
  | nil => simp [paths]
  | cons pair rest ih =>
      cases pair with
      | mk left right =>
          have heads : left ≠ right := different (left, right) (by simp)
          have tails : ∀ pair ∈ rest, pair.1 ≠ pair.2 := by
            intro value member
            exact different value (by simp [member])
          have noDuplicates := ih tails
          apply (List.nodup_append).2
          refine ⟨noDuplicates.map (fun _ _ equal => (List.cons.inj equal).2),
            noDuplicates.map (fun _ _ equal => (List.cons.inj equal).2), ?_⟩
          intro first firstMember second secondMember equal
          obtain ⟨firstTail, _, firstEqual⟩ := List.mem_map.mp firstMember
          obtain ⟨secondTail, _, secondEqual⟩ := List.mem_map.mp secondMember
          have same : left :: firstTail = right :: secondTail :=
            firstEqual.trans (equal.trans secondEqual.symm)
          exact heads (List.cons.inj same).1

theorem paths_equal_length (pairs : List (Block × Block))
    (message : List Block) (member : message ∈ paths pairs) :
    message.length = pairs.length := by
  induction pairs generalizing message with
  | nil =>
      simp [paths] at member
      simp [member]
  | cons pair rest ih =>
      cases pair with
      | mk left right =>
          simp only [paths, List.mem_append, List.mem_map] at member
          rcases member with ⟨tail, tailMember, rfl⟩ | ⟨tail, tailMember, rfl⟩
          · simp [ih tail tailMember]
          · simp [ih tail tailMember]

theorem every_path_reaches (compress : State → Block → State)
    (state : State) (pairs : List (Block × Block))
    (valid : validPairs compress state pairs)
    (message : List Block) (member : message ∈ paths pairs) :
    Cryptopals.Joux.iterate compress state message =
      finalState compress state pairs := by
  induction pairs generalizing state message with
  | nil =>
      simp [paths] at member
      simp [member, Cryptopals.Joux.iterate, finalState]
  | cons pair rest ih =>
      cases pair with
      | mk left right =>
          obtain ⟨equal, restValid⟩ := valid
          simp only [paths, List.mem_append, List.mem_map] at member
          rcases member with ⟨tail, tailMember, rfl⟩ | ⟨tail, tailMember, rfl⟩
          · simpa [Cryptopals.Joux.iterate, finalState] using
              ih (compress state left) restValid tail tailMember
          · simpa [Cryptopals.Joux.iterate, finalState, ← equal] using
              ih (compress state left) restValid tail tailMember

/-- Every generated path is equally long; MD-strengthening padding therefore
    agrees, so a shared pre-padding state implies a shared final digest. -/
theorem equal_digests_after_length_padding (compress : State → Block → State)
    (pad : Nat → List Block) (state : State) (pairs : List (Block × Block))
    (valid : validPairs compress state pairs)
    (left right : List Block) (leftMember : left ∈ paths pairs)
    (rightMember : right ∈ paths pairs) :
    Cryptopals.Joux.iterate compress state (left ++ pad left.length) =
      Cryptopals.Joux.iterate compress state (right ++ pad right.length) := by
  rw [Cryptopals.Joux.iterate_append, Cryptopals.Joux.iterate_append]
  rw [every_path_reaches compress state pairs valid left leftMember,
    every_path_reaches compress state pairs valid right rightMember]
  rw [paths_equal_length pairs left leftMember,
    paths_equal_length pairs right rightMember]

end Cryptopals.JouxFull
