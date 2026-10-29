import SEACoefficientOdeLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! Integer array properties of the ODE loop. Initialized cells and every
future zero are preserved literally; all positive-index writes are canonical.
These facts do not require the larger power-series interpretation. -/
namespace Cryptopals.SEACoefficientOdeStructure

open SEACoefficientOdeLoopWork

attribute [local irreducible] SEACoefficientRowsWork.ode run

def CanonicalPositive (p : Nat) (state : Frame) : Prop :=
  ∀ i, 0 < i → (0 ≤ state.unit i ∧ state.unit i<p) ∧ (0 ≤ state.differential i ∧ state.differential i<p)

theorem returned_step_witness (csharp : Bool) (p n : Nat) (a b : Int) (before after : Frame)
    (returned : (step csharp p n a b before).value=some after) :
    ∃ cells, (SEACoefficientRowsWork.ode csharp p n a b before.unit before.differential).value=some cells ∧
      after=write before n cells := by
  dsimp only [step] at returned
  cases found : (SEACoefficientRowsWork.ode csharp p n a b before.unit before.differential).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨cells,rfl,returned.symm⟩

theorem returned_step_untouched (csharp : Bool) (p n : Nat) (a b : Int) (before after : Frame)
    (returned : (step csharp p n a b before).value=some after) (i : Nat) (different : i≠n) :
    after.unit i=before.unit i ∧ after.differential i=before.differential i := by
  obtain ⟨cells,_,rfl⟩ := returned_step_witness csharp p n a b before after returned
  simp only [write,Function.update_of_ne different,and_self]

theorem initial_canonical (p : Nat) (positive : 0<p) : CanonicalPositive p initial := by
  intro i hi
  have different : i≠0 := by omega
  simp only [initial,ite_eq_right different]
  constructor <;> exact ⟨le_refl _,by exact_mod_cast positive⟩

theorem returned_step_canonical (csharp : Bool) (p n : Nat) (positive : 0<p) (a b : Int)
    (before after : Frame) (valid : CanonicalPositive p before)
    (returned : (step csharp p n a b before).value=some after) : CanonicalPositive p after := by
  obtain ⟨cells,found,rfl⟩ := returned_step_witness csharp p n a b before after returned
  intro i hi
  by_cases same : i=n
  · subst i
    have canonical := SEACoefficientRowsWork.ode_output_canonical csharp p n positive a b before.unit before.differential cells found
    simpa only [write,Function.update_self] using
      And.intro (canonical 16 (by simp [SEACoefficientRowPrograms.outputs]))
        (canonical 19 (by simp [SEACoefficientRowPrograms.outputs]))
  · simpa only [write,Function.update_of_ne same] using valid i hi

theorem returned_run_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a b : Int) (count : Nat)
    (answer : Frame) (returned : (run csharp p a b count).value=some answer) : CanonicalPositive p answer := by
  induction count generalizing answer with
  | zero =>
    rw [run] at returned
    have same : initial=answer := Option.some.inj returned
    rw [← same]
    exact initial_canonical p positive
  | succ count ih =>
    rw [run] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
    exact returned_step_canonical csharp p (count+2) positive a b before answer (ih before earlier) later

theorem returned_initial_cells (csharp : Bool) (p : Nat) (a b : Int) (count : Nat) (answer : Frame)
    (returned : (run csharp p a b count).value=some answer) (i : Nat) (low : i<2) :
    answer.unit i=initial.unit i ∧ answer.differential i=initial.differential i := by
  induction count generalizing answer with
  | zero =>
    rw [run] at returned
    cases Option.some.inj returned
    exact ⟨rfl,rfl⟩
  | succ count ih =>
    rw [run] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
    have retained := returned_step_untouched csharp p (count+2) a b before answer later i (by omega)
    have original := ih before earlier
    exact ⟨retained.1.trans original.1,retained.2.trans original.2⟩

theorem returned_future_zero (csharp : Bool) (p : Nat) (a b : Int) (count : Nat) (answer : Frame)
    (returned : (run csharp p a b count).value=some answer) (i : Nat) (future : count+1 < i) :
    answer.unit i=0 ∧ answer.differential i=0 := by
  induction count generalizing answer with
  | zero =>
    rw [run] at returned
    cases Option.some.inj returned
    simp only [initial,ite_eq_right (by omega : i≠0),and_self]
  | succ count ih =>
    rw [run] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
    have retained := returned_step_untouched csharp p (count+2) a b before answer later i (by omega)
    have original := ih before earlier (by omega)
    exact ⟨retained.1.trans original.1,retained.2.trans original.2⟩

def coefficient (state : Frame) (k : Nat) : Int := if k=0 then 0 else state.unit (k+1)
def values (precision : Nat) (state : Frame) : List Int :=
  List.ofFn (fun k : Fin (precision+1) => coefficient state k.val)

theorem values_length (precision : Nat) (state : Frame) : (values precision state).length=precision+1 := List.length_ofFn

theorem coefficient_canonical (p : Nat) (positive : 0<p) (state : Frame) (valid : CanonicalPositive p state) (k : Nat) :
    0 ≤ coefficient state k ∧ coefficient state k<p := by
  unfold coefficient
  split
  · exact ⟨le_refl _,by exact_mod_cast positive⟩
  · exact (valid (k+1) (by omega)).1

end Cryptopals.SEACoefficientOdeStructure
