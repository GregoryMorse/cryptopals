import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! One normalization pass for a kernel buffer. The C# value is its
conditional signed-remainder correction, and Python uses Euclidean mod.
Every original raw height is a premise about incoming data, not an observed
partial trace. Output canonical representatives need no input-height premise. -/
namespace Cryptopals.SEAKernelNormalizeWork

def Canonical (p : Nat) (values : List Int) : Prop := ∀ value∈values, 0 ≤ value ∧ value<p

structure Report where
  values : List Int
  work : Nat

def reduce (csharp : Bool) (p : Nat) : List Int → Report
  | [] => ⟨[],1⟩
  | value::rest =>
      let later := reduce csharp p rest
      ⟨SEAFieldScalarWork.normalize csharp p value::later.values,
        SEAFieldScalarWork.normalizeCost csharp p value+2+later.work⟩

def budget (p bits length : Nat) : Nat := length*(SEAFieldScalarWork.normalizeBudget p bits+2)+1

theorem values_erasure (csharp : Bool) (p : Nat) (values : List Int) :
    (reduce csharp p values).values=values.map (SEAFieldScalarWork.normalize csharp p) := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp only [reduce,List.map_cons,ih]

theorem result_length (csharp : Bool) (p : Nat) (values : List Int) :
    (reduce csharp p values).values.length=values.length := by rw [values_erasure,List.length_map]

theorem complete_cost (csharp : Bool) (p bits : Nat) (positive : 0<p) (values : List Int)
    (bounded : SEASeriesReductionWork.Bounded values bits) :
    (reduce csharp p values).work ≤ budget p bits values.length := by
  induction values with
  | nil => simp [reduce,budget]
  | cons value rest ih =>
    have first := SEAFieldScalarWork.normalize_complete_cost csharp p bits positive value (bounded value List.mem_cons_self)
    have later := ih (fun x member => bounded x (List.mem_cons_of_mem value member))
    simp only [reduce,budget,List.length_cons,Nat.add_mul,Nat.one_mul] at *
    omega

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (values : List Int) :
    Canonical p (reduce csharp p values).values := by
  rw [values_erasure]
  intro value member
  obtain ⟨original,_,rfl⟩ := List.mem_map.mp member
  exact SEAFieldScalarWork.normalize_canonical csharp p positive original

theorem canonical_getD (p : Nat) (positive : 0<p) (values : List Int) (valid : Canonical p values) (i : Nat) :
    0 ≤ values.getD i 0 ∧ values.getD i 0<p := by
  by_cases within : i<values.length
  · rw [List.getD_eq_getElem _ _ within]
    exact valid _ (List.getElem_mem within)
  · rw [List.getD_eq_default _ _ (by omega)]
    exact ⟨le_refl _,by exact_mod_cast positive⟩

theorem canonical_bits (p : Nat) (values : List Int) (valid : Canonical p values) :
    SEASeriesReductionWork.Bounded values p.size :=
  fun value member => SchoofCrtStepWork.canonical_bits value p p.size (valid value member) (Nat.le_refl _)

theorem canonical_of_getD (p : Nat) (values : List Int)
    (valid : ∀ i, 0 ≤ values.getD i 0 ∧ values.getD i 0<p) : Canonical p values := by
  intro value member
  obtain ⟨i,hi,atIndex⟩ := List.mem_iff_getElem.mp member
  have found := valid i
  rwa [List.getD_eq_getElem _ _ hi,atIndex] at found

theorem result_coefficient (csharp : Bool) (p : Nat) (values : List Int) (n : Nat) (within : n<values.length) :
    (reduce csharp p values).values.getD n 0=SEAFieldScalarWork.normalize csharp p (values.getD n 0) := by
  rw [values_erasure,List.getD_eq_getElem (values.map (SEAFieldScalarWork.normalize csharp p)) 0
    (by simpa only [List.length_map] using within),List.getElem_map,List.getD_eq_getElem values 0 within]

theorem result_field (csharp : Bool) (p : Nat) (positive : 0<p) (values : List Int) (n : Nat) (within : n<values.length) :
    ((reduce csharp p values).values.getD n 0 : ZMod p)=(values.getD n 0 : ZMod p) := by
  rw [result_coefficient csharp p values n within,SEAFieldScalarWork.normalize_field csharp p positive]

theorem host_values_agree (p : Nat) (positive : 0<p) (values : List Int) :
    (reduce false p values).values=(reduce true p values).values := by
  rw [values_erasure,values_erasure]
  apply List.map_congr_left
  intro value _
  exact SEAFieldScalarWork.normalization_host_agreement p positive value

end Cryptopals.SEAKernelNormalizeWork
