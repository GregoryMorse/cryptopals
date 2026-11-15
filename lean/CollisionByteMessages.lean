import CollisionJouxController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionByteMessages

open CollisionJouxController

variable {Item : Type}

/-- Exactly the source's left-to-right expansion order. -/
def expand (messages : List (List Item)) (pair : Item × Item) : List (List Item) :=
  messages.flatMap fun message => [message ++ [pair.1], message ++ [pair.2]]

def materialize (pairs : List (Item × Item)) : List (List Item) :=
  pairs.foldl expand [[]]

theorem expand_append (left right : List (List Item)) (pair : Item × Item) :
    expand (left ++ right) pair = expand left pair ++ expand right pair := by
  simp [expand, List.flatMap_append]

theorem expand_cons_map (messages : List (List Item)) (pair : Item × Item) (first : Item) :
    expand (messages.map (first :: ·)) pair = (expand messages pair).map (first :: ·) := by
  simp [expand, List.flatMap_map, List.map_flatMap]

theorem paths_snoc (pairs : List (Item × Item)) (pair : Item × Item) :
    JouxFull.paths (pairs ++ [pair]) = expand (JouxFull.paths pairs) pair := by
  induction pairs with
  | nil => simp [JouxFull.paths, expand]
  | cons head rest ih =>
      rcases head with ⟨left, right⟩
      simp only [List.cons_append, JouxFull.paths, ih, expand_append, expand_cons_map]

theorem materialize_exact_order (pairs : List (Item × Item)) :
    materialize pairs = JouxFull.paths pairs := by
  induction pairs using List.reverseRecOn with
  | nil => rfl
  | append_singleton pairs pair ih =>
      simp only [materialize, List.foldl_append, List.foldl_cons, List.foldl_nil] at ih ⊢
      rw [ih, paths_snoc]

def UniformWidth (width : Nat) (blocks : List (List Item)) : Prop :=
  ∀ block ∈ blocks, block.length = width

theorem flatten_length (width : Nat) (blocks : List (List Item))
    (sized : UniformWidth width blocks) : blocks.flatten.length = blocks.length * width := by
  induction blocks with
  | nil => simp
  | cons head rest ih =>
      have headWidth := sized head (by simp)
      have restWidth : UniformWidth width rest := fun value member =>
        sized value (List.mem_cons_of_mem _ member)
      simp only [List.flatten_cons, List.length_append, List.length_cons]
      rw [headWidth, ih restWidth, Nat.succ_mul, Nat.add_comm]

theorem flatten_injective (width : Nat) (positive : 0 < width)
    (left right : List (List Item))
    (leftSized : UniformWidth width left) (rightSized : UniformWidth width right)
    (equal : left.flatten = right.flatten) : left = right := by
  induction left generalizing right with
  | nil =>
      cases right with
      | nil => rfl
      | cons head rest =>
          have headWidth := rightSized head (by simp)
          have lengths := congrArg List.length equal
          simp only [List.flatten_nil, List.flatten_cons, List.length_nil, List.length_append] at lengths
          omega
  | cons head rest ih =>
      cases right with
      | nil =>
          have headWidth := leftSized head (by simp)
          have lengths := congrArg List.length equal
          simp only [List.flatten_nil, List.flatten_cons, List.length_nil, List.length_append] at lengths
          omega
      | cons other tail =>
          have headWidth := leftSized head (by simp)
          have otherWidth := rightSized other (by simp)
          have heads := congrArg (List.take width) equal
          simp only [List.flatten_cons] at heads equal
          have first : head = other := by
            rw [← headWidth, List.take_left] at heads
            rw [headWidth, ← otherWidth, List.take_left] at heads
            exact heads
          have tails : rest.flatten = tail.flatten := by
            rw [first] at equal
            exact List.append_cancel_left equal
          have restSized : UniformWidth width rest := fun value member =>
            leftSized value (List.mem_cons_of_mem _ member)
          have tailSized : UniformWidth width tail := fun value member =>
            rightSized value (List.mem_cons_of_mem _ member)
          exact congrArg₂ List.cons first (ih tail restSized tailSized tails)

theorem paths_uniform_width (pairs : List (Block × Block))
    (sized : ∀ pair ∈ pairs, pair.1.length = 16 ∧ pair.2.length = 16)
    (message : List Block) (member : message ∈ JouxFull.paths pairs) :
    UniformWidth 16 message := by
  induction pairs generalizing message with
  | nil => simp [JouxFull.paths] at member; subst message; simp [UniformWidth]
  | cons pair rest ih =>
      rcases pair with ⟨left, right⟩
      have head := sized (left, right) (by simp)
      have restSized : ∀ pair ∈ rest, pair.1.length = 16 ∧ pair.2.length = 16 :=
        fun pair member => sized pair (List.mem_cons_of_mem _ member)
      simp only [JouxFull.paths, List.mem_append, List.mem_map] at member
      rcases member with ⟨tail, tailMember, rfl⟩ | ⟨tail, tailMember, rfl⟩
      · intro block member
        rcases List.mem_cons.mp member with rfl | later
        · exact head.1
        · exact ih restSized tail tailMember block later
      · intro block member
        rcases List.mem_cons.mp member with rfl | later
        · exact head.2
        · exact ih restSized tail tailMember block later

theorem flattened_paths_distinct (pairs : List (Block × Block))
    (valid : ∀ pair ∈ pairs, pair.1 ≠ pair.2 ∧ pair.1.length = 16 ∧ pair.2.length = 16) :
    ((JouxFull.paths pairs).map List.flatten).Nodup := by
  apply FiniteCollisionSearch.map_nodup_of_injective _ _
    (JouxFull.paths_nodup pairs (fun pair member => (valid pair member).1))
  intro left leftIn right rightIn equal
  exact flatten_injective 16 (by decide) left right
    (paths_uniform_width pairs (fun pair member => (valid pair member).2) left leftIn)
    (paths_uniform_width pairs (fun pair member => (valid pair member).2) right rightIn) equal

theorem source_materialization (pairs : List (Block × Block))
    (valid : ∀ pair ∈ pairs, pair.1 ≠ pair.2 ∧ pair.1.length = 16 ∧ pair.2.length = 16) :
    ((materialize pairs).map List.flatten).length = 2 ^ pairs.length ∧
    ((materialize pairs).map List.flatten).Nodup ∧
    ∀ message ∈ (materialize pairs).map List.flatten, message.length = 16 * pairs.length := by
  rw [materialize_exact_order]
  refine ⟨by simp [JouxFull.paths_count], flattened_paths_distinct pairs valid, ?_⟩
  intro message member
  obtain ⟨blocks, blocksIn, rfl⟩ := List.mem_map.mp member
  rw [flatten_length 16 blocks (paths_uniform_width pairs (fun pair member => (valid pair member).2)
    blocks blocksIn), JouxFull.paths_equal_length pairs blocks blocksIn, Nat.mul_comm]

end Cryptopals.CollisionByteMessages
