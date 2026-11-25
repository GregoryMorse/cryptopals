import PaddingWindowRefine47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicRefinement47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47

/-- The canonical positive multiplier and residue window for one refinement. -/
structure Window where
  multiplier : Nat
  modulus : Nat
  lower : Nat
  upper : Nat
  multiplierPositive : 0 < multiplier
  modulusPositive : 0 < modulus
  ordered : lower ≤ upper
  upperBelow : upper < modulus

def Passes (window : Window) (message : Int) : Prop :=
  (window.lower : Int) ≤
      (message * (window.multiplier : Int)) % (window.modulus : Int) ∧
    (message * (window.multiplier : Int)) % (window.modulus : Int) ≤
      (window.upper : Int)

/-- A non-singleton candidate set retains its input intervals and a compact
list of modular-window constraints instead of enumerating quotient bands. -/
structure State where
  base : List Interval
  windows : List Window

def Contains (state : State) (message : Int) : Prop :=
  ContainsAny state.base message ∧
    ∀ window ∈ state.windows, Passes window message

def addWindow (state : State) (window : Window) : State :=
  { state with windows := window :: state.windows }

def storageCells (state : State) : Nat :=
  state.base.length + state.windows.length

theorem add_window_contains_iff (state : State) (window : Window)
    (message : Int) :
    Contains (addWindow state window) message ↔
      Contains state message ∧ Passes window message := by
  constructor
  · rintro ⟨inside, all⟩
    refine ⟨⟨inside, ?_⟩, all window (by simp [addWindow])⟩
    intro prior member
    exact all prior (by simp [addWindow, member])
  · rintro ⟨⟨inside, all⟩, current⟩
    refine ⟨inside, ?_⟩
    intro chosen member
    rcases List.mem_cons.mp member with equal | previous
    · subst chosen
      exact current
    · exact all chosen previous

theorem add_window_storage (state : State) (window : Window) :
    storageCells (addWindow state window) = storageCells state + 1 := by
  simp only [storageCells, addWindow, List.length_cons]
  omega

/-- Four natural-number fields per window and two integer endpoints per base
interval; proof fields are erased. This counts value words, not bit storage. -/
def storageWords (state : State) : Nat :=
  2 * state.base.length + 4 * state.windows.length

theorem add_window_storage_words (state : State) (window : Window) :
    storageWords (addWindow state window) = storageWords state + 4 := by
  simp only [storageWords, addWindow, List.length_cons]
  omega

def addWindows (state : State) (windows : List Window) : State :=
  windows.foldl addWindow state

theorem add_windows_storage_words (state : State) (windows : List Window) :
    storageWords (addWindows state windows) =
      storageWords state + 4 * windows.length := by
  induction windows generalizing state with
  | nil => simp [addWindows]
  | cons window rest ih =>
      change storageWords (addWindows (addWindow state window) rest) =
        storageWords state + 4 * (window :: rest).length
      rw [ih, add_window_storage_words]
      simp only [List.length_cons]
      omega

theorem add_windows_contains_iff (state : State) (windows : List Window)
    (message : Int) :
    Contains (addWindows state windows) message ↔
      Contains state message ∧ ∀ window ∈ windows, Passes window message := by
  induction windows generalizing state with
  | nil => simp [addWindows]
  | cons window rest ih =>
      change Contains (addWindows (addWindow state window) rest) message ↔ _
      rw [ih, add_window_contains_iff]
      constructor
      · rintro ⟨⟨inside, current⟩, later⟩
        refine ⟨inside, ?_⟩
        intro chosen member
        rcases List.mem_cons.mp member with equal | previous
        · subst chosen
          exact current
        · exact later chosen previous
      · rintro ⟨inside, all⟩
        refine ⟨⟨inside, all window (by simp)⟩, ?_⟩
        intro chosen member
        exact all chosen (List.mem_cons_of_mem _ member)

private instance (interval : Interval) (message : Int) :
    Decidable (PaddingIntervals.Contains interval message) := by
  unfold PaddingIntervals.Contains
  infer_instance

private instance (window : Window) (message : Int) :
    Decidable (Passes window message) := by
  unfold Passes
  infer_instance

def baseAnyBool (intervals : List Interval) (message : Int) : Bool :=
  match intervals with
  | [] => false
  | interval :: rest =>
      decide (PaddingIntervals.Contains interval message) ||
        baseAnyBool rest message

theorem base_any_bool_correct (intervals : List Interval) (message : Int) :
    baseAnyBool intervals message = true ↔ ContainsAny intervals message := by
  induction intervals with
  | nil => simp [baseAnyBool, ContainsAny]
  | cons interval rest ih =>
      rw [PaddingOracleHostMerge.containsAny_cons]
      simp [baseAnyBool, ih]

def windowsAllBool (windows : List Window) (message : Int) : Bool :=
  match windows with
  | [] => true
  | window :: rest =>
      decide (Passes window message) && windowsAllBool rest message

theorem windows_all_bool_correct (windows : List Window) (message : Int) :
    windowsAllBool windows message = true ↔
      ∀ window ∈ windows, Passes window message := by
  induction windows with
  | nil => simp [windowsAllBool]
  | cons window rest ih => simp [windowsAllBool, ih]

def containsBool (state : State) (message : Int) : Bool :=
  baseAnyBool state.base message && windowsAllBool state.windows message

theorem contains_bool_correct (state : State) (message : Int) :
    containsBool state message = true ↔ Contains state message := by
  simp only [containsBool, Bool.and_eq_true, base_any_bool_correct,
    windows_all_bool_correct, Contains]

def refineEager (intervals : List Interval) (window : Window) :
    List Interval :=
  windowRefine intervals (window.multiplier : Int) (window.modulus : Int)
    (window.lower : Int) (window.upper : Int)

theorem refine_eager_correct (intervals : List Interval) (window : Window)
    (message : Int) (nonnegative : 0 ≤ message) :
    ContainsAny (refineEager intervals window) message ↔
      ContainsAny intervals message ∧ Passes window message := by
  unfold refineEager Passes
  exact windowRefine_residue_iff intervals (window.multiplier : Int)
    (window.modulus : Int) (window.lower : Int) (window.upper : Int)
    message
    (by have := window.multiplierPositive; omega)
    (by have := window.modulusPositive; omega)
    nonnegative (by omega)
    (by have := window.upperBelow; omega)

/-- Materialization specifies the symbolic state; it is not needed to add a
constraint or test the representation invariant. -/
def materialize (state : State) : List Interval :=
  state.windows.foldl refineEager state.base

private theorem fold_correct (base : List Interval) (windows : List Window)
    (message : Int) (nonnegative : 0 ≤ message) :
    ContainsAny (windows.foldl refineEager base) message ↔
      ContainsAny base message ∧ ∀ window ∈ windows, Passes window message := by
  induction windows generalizing base with
  | nil => simp
  | cons window rest ih =>
      simp only [List.foldl_cons]
      rw [ih (refineEager base window)]
      rw [refine_eager_correct base window message nonnegative]
      constructor
      · rintro ⟨⟨inside, current⟩, later⟩
        refine ⟨inside, ?_⟩
        intro chosen member
        rcases List.mem_cons.mp member with equal | previous
        · subst chosen
          exact current
        · exact later chosen previous
      · rintro ⟨inside, all⟩
        refine ⟨⟨inside, all window (by simp)⟩, ?_⟩
        intro chosen member
        exact all chosen (List.mem_cons_of_mem _ member)

theorem materialize_correct (state : State) (message : Int)
    (nonnegative : 0 ≤ message) :
    ContainsAny (materialize state) message ↔ Contains state message := by
  exact fold_correct state.base state.windows message nonnegative

theorem contains_bool_materialize_iff (state : State) (message : Int)
    (nonnegative : 0 ≤ message) :
    containsBool state message = true ↔
      ContainsAny (materialize state) message := by
  rw [contains_bool_correct]
  exact (materialize_correct state message nonnegative).symm

theorem add_window_materialize_correct (state : State) (window : Window)
    (message : Int) (nonnegative : 0 ≤ message) :
    ContainsAny (materialize (addWindow state window)) message ↔
      ContainsAny (materialize state) message ∧ Passes window message := by
  rw [materialize_correct _ _ nonnegative,
    add_window_contains_iff, ← materialize_correct _ _ nonnegative]

end Cryptopals.PaddingSymbolicRefinement47
