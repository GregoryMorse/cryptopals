import CollisionDiamondController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDiamondFailure

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

variable {State : Type} [DecidableEq State]

def parentFlags (encode : State → Nat) : List State → Nat → Bool
  | [], _ => false
  | parent :: rest, key => if encode parent = key then true else parentFlags encode rest key

theorem parent_flag_matches (encode : State → Nat) (injective : Function.Injective encode)
    (parents : List State) (parent : State) :
    parentFlags encode parents (encode parent) = decide (parent ∈ parents) := by
  induction parents with
  | nil => rfl
  | cons head rest ih =>
      by_cases equal : head = parent
      · simp [parentFlags, equal]
      · have different : encode head ≠ encode parent := fun same => equal (injective same)
        simp [parentFlags, different, Ne.symm equal, ih]

omit [DecidableEq State] in
theorem parent_flag_append (encode : State → Nat) (parents : List State) (parent : State) (key : Nat) :
    parentFlags encode (parents ++ [parent]) key =
      if encode parent = key then true else parentFlags encode parents key := by
  induction parents with
  | nil => simp [parentFlags]
  | cons head rest ih =>
      by_cases first : encode head = key <;> by_cases last : encode parent = key <;>
        simp [parentFlags, first, last, ih]

theorem merge_shape_requires_odd (compress : State → Block → State) (encode : State → Nat)
    (first rounds level : Nat) (current seen : List State)
    (failed : (merge compress encode first rounds level current seen).outcome = .error .shape) :
    current.length % 2 = 1 := by
  induction current using List.twoStepInduction generalizing seen with
  | nil => simp [merge] at failed
  | singleton state => rfl
  | cons_cons left right rest ih =>
      cases hit : (attempt compress encode first rounds level left right).hit with
      | none => simp [merge, hit] at failed
      | some triple =>
          rcases triple with ⟨leftBlock, rightBlock, parent⟩
          by_cases duplicate : parent ∈ seen
          · simp [merge, hit, duplicate] at failed
          · cases tail : (merge compress encode first rounds level rest (parent :: seen)).outcome with
            | ok value => simp [merge, hit, duplicate, tail, Except.map] at failed
            | error failure =>
                simp only [merge, hit, ite_eq_right duplicate, tail, Except.map, Except.error.injEq] at failed
                subst failure
                have odd := ih (parent :: seen) tail
                simp only [List.length_cons]
                omega

theorem build_shape_impossible (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (current : List State)
    (size : current.length = 2 ^ depth) :
    (CollisionDiamondController.build compress encode first rounds depth level current).outcome ≠ .error .shape := by
  induction depth generalizing level current with
  | zero =>
      cases current with
      | nil => simp at size
      | cons root rest =>
          have empty : rest = [] := by simpa using size
          subst rest
          simp [CollisionDiamondController.build]
  | succ depth ih =>
      intro failed
      cases merged : (merge compress encode first rounds level current []).outcome with
      | error failure =>
          simp only [CollisionDiamondController.build, merged, Except.error.injEq] at failed
          subst failure
          have odd := merge_shape_requires_odd compress encode first rounds level current [] merged
          rw [size, Nat.pow_succ] at odd
          omega
      | ok next =>
          have valid := merge_sound compress encode injective first rounds level current [] next merged
          have count := valid.2.2.2.1
          have nextSize : next.parents.length = 2 ^ depth := by
            rw [size, Nat.pow_succ] at count
            omega
          have later := ih (level + 1) next.parents nextSize
          cases tail : (CollisionDiamondController.build compress encode first rounds depth (level + 1) next.parents).outcome with
          | ok diamond => simp [CollisionDiamondController.build, merged, tail, Except.map] at failed
          | error failure =>
              simp only [CollisionDiamondController.build, merged, tail, Except.map, Except.error.injEq] at failed
              subst failure
              exact later tail

end Cryptopals.CollisionDiamondFailure
