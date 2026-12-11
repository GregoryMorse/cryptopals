import Mathlib.Logic.Equiv.Prod

set_option autoImplicit false
set_option Elab.async false

/-! A finite or infinite function source splits into prior coordinates, one
fresh coordinate, and the untouched tail. Finiteness is needed only for the
subsequent counting law, not for this bijection. -/
namespace Cryptopals.FinitePriorNextTailCoordinates

variable {Index Table World : Type*}
  [DecidableEq Index] (prior : Index → Prop) [DecidablePred prior]
  (next : Index) (fresh : ¬ prior next)

def Remaining := {i : Index // ¬ prior i}

def Tail := {i : Remaining prior // i ≠ ⟨next, fresh⟩}

def rawCoordinates :
    (Index → Table) ≃
      (({i : Index // prior i} → Table) ×
        (Table × (Tail prior next fresh → Table))) := by
  let first : (Index → Table) ≃
      (({i : Index // prior i} → Table) ×
        (Remaining prior → Table)) :=
    Equiv.piEquivPiSubtypeProd prior (fun _ => Table)
  let second : (Remaining prior → Table) ≃
      Table × (Tail prior next fresh → Table) :=
    Equiv.funSplitAt (⟨next, fresh⟩ : Remaining prior) Table
  exact {
    toFun := fun source => ((first source).1, second (first source).2)
    invFun := fun parts => first.symm (parts.1, second.symm parts.2)
    left_inv := by
      intro source
      change first.symm
        ((first source).1, second.symm (second (first source).2)) = source
      rw [second.symm_apply_apply]
      exact first.symm_apply_apply source
    right_inv := by
      intro parts
      change ((first (first.symm (parts.1, second.symm parts.2))).1,
        second (first (first.symm (parts.1, second.symm parts.2))).2) = parts
      rw [first.apply_symm_apply, second.apply_symm_apply]
  }

def sourceCoordinates :
    ((Index → Table) × World) ≃
      ((({i : Index // prior i} → Table) × World) ×
        (Table × (Tail prior next fresh → Table))) := by
  let split := rawCoordinates (Table := Table) prior next fresh
  exact {
    toFun := fun source =>
      (((split source.1).1, source.2), (split source.1).2)
    invFun := fun parts =>
      (split.symm (parts.1.1, parts.2), parts.1.2)
    left_inv := by
      intro source
      change (split.symm (split source.1), source.2) = source
      rw [split.symm_apply_apply]
    right_inv := by
      intro parts
      change (((split (split.symm (parts.1.1, parts.2))).1,
        parts.1.2), (split (split.symm (parts.1.1, parts.2))).2) = parts
      rw [split.apply_symm_apply]
  }

theorem source_prior (source : (Index → Table) × World) :
    (sourceCoordinates (Table := Table) prior next fresh source).1 =
      ((fun i : {i : Index // prior i} => source.1 i), source.2) := rfl

theorem source_next (source : (Index → Table) × World) :
    (sourceCoordinates (Table := Table) prior next fresh source).2.1 =
      source.1 next := rfl

end Cryptopals.FinitePriorNextTailCoordinates
