import SEAControllerFallback
import SchoofCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual refinement-slot access and singleton replacement. List.set is
the mathematical array update, not a requirement to copy the native array;
the conservative copy allowance covers the complete structural operation.
Invalid slots remain distinct failed outcomes with paid access work. -/
namespace Cryptopals.SEARefinementSlotWork

open SEAControllerFallback SchoofCrtStepWork

structure Report where
  result : Option (List Observation)
  work : Nat

def singleton (previous : Observation) (value : Int) : Observation := ⟨previous.ell, [value]⟩

def readCost (index capacity : Nat) : Nat := charge index capacity + charge index 0 + 4

def compute (index : Nat) (value : Int) (observations : List Observation) : Report :=
  match observations[index]? with
  | none => ⟨none, readCost index observations.length+1⟩
  | some previous => ⟨some (observations.set index (singleton previous value)),
      readCost index observations.length+charge previous.ell 0+charge value 0+2*observations.length+8⟩

def ellBits : List Observation → Nat
  | [] => 0
  | item :: rest => max item.ell.natAbs.size (ellBits rest)

def budget (index : Nat) (value : Int) (observations : List Observation) : Nat :=
  readCost index observations.length + 2*(2*(ellBits observations+value.natAbs.size+1)+1)^2+2*observations.length+8

theorem source_result (index : Nat) (value : Int) (observations : List Observation) (previous : Observation)
    (found : observations[index]? = some previous) :
    (compute index value observations).result = some (observations.set index (singleton previous value)) := by
  simp only [compute, found]

theorem missing_slot (index : Nat) (value : Int) (observations : List Observation)
    (missing : observations[index]? = none) : (compute index value observations).result = none := by
  simp only [compute, missing]

theorem length_preserved (index : Nat) (value : Int) (observations : List Observation) (previous : Observation) :
    (observations.set index (singleton previous value)).length = observations.length := List.length_set

theorem updated_slot (index : Nat) (value : Int) (observations : List Observation) (previous : Observation)
    (within : index < observations.length) :
    (observations.set index (singleton previous value))[index]? = some (singleton previous value) :=
  List.getElem?_set_self within

theorem untouched_slot (index other : Nat) (value : Int) (observations : List Observation) (previous : Observation)
    (different : index ≠ other) :
    (observations.set index (singleton previous value))[other]? = observations[other]? :=
  List.getElem?_set_ne different

theorem moduli_preserved (index : Nat) (value : Int) (observations : List Observation) (previous : Observation)
    (found : observations[index]? = some previous) :
    (observations.set index (singleton previous value)).map Observation.ell = observations.map Observation.ell := by
  obtain ⟨within, same⟩ := List.getElem?_eq_some_iff.mp found
  have setOriginal := List.set_getElem_self (as := observations.map Observation.ell) (i := index)
    (by simpa only [List.length_map] using within)
  simpa only [List.map_set, singleton, List.getElem_map, same] using setOriginal

theorem predicate_preserved (predicate : Observation → Prop) (index : Nat) (value : Int)
    (observations : List Observation) (previous : Observation)
    (old : ∀ item ∈ observations, predicate item) (next : predicate (singleton previous value)) :
    ∀ item ∈ observations.set index (singleton previous value), predicate item := by
  intro item member
  rcases List.mem_or_eq_of_mem_set member with belongs | same
  · exact old item belongs
  · exact same.symm ▸ next

theorem ell_bits (observations : List Observation) (item : Observation) (member : item ∈ observations) :
    item.ell.natAbs.size ≤ ellBits observations := by
  induction observations with
  | nil => cases member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst item; exact Nat.le_max_left _ _
      · exact (ih later).trans (Nat.le_max_right _ _)

theorem complete_cost (index : Nat) (value : Int) (observations : List Observation) :
    (compute index value observations).work ≤ budget index value observations := by
  unfold compute
  split
  · dsimp only [budget]; omega
  · rename_i previous found
    have member := List.mem_of_getElem? found
    have bounded := ell_bits observations previous member
    have copied := charge_bound previous.ell 0 (ellBits observations+value.natAbs.size+1) (by omega) (by simp)
    have valueCopied := charge_bound value 0 (ellBits observations+value.natAbs.size+1) (by omega) (by simp)
    dsimp only [budget]
    omega

end Cryptopals.SEARefinementSlotWork
