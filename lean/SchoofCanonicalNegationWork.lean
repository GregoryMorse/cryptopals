import SchoofSignedProductWork

set_option autoImplicit false

/-! The two native polynomial negations differ on high zero cells.
On normalized inputs their literal arrays agree, with source-sized work. -/
namespace Cryptopals.SchoofCanonicalNegationWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork

def python (p : Nat) (values : List Int) : List Int :=
  values.map (fun value => (-value)%(p:Int))

theorem reduce_of_cells (p : Nat) (values : List Int) (valid : Canonical p values) :
    reduceIntegerCoefficients p values=values := by
  induction values with
  | nil => rfl
  | cons head rest ih =>
      have hc := valid head List.mem_cons_self
      have tail : Canonical p rest := fun value member => valid value (List.mem_cons_of_mem head member)
      change head%(p:Int)::reduceIntegerCoefficients p rest=head::rest
      rw [cell_reduced p head hc,ih tail]

theorem normalize_of_cells (p : Nat) (values : List Int) (valid : Canonical p values) :
    normalizeFieldArray p values=trimIntegerHighZeros values := by
  unfold normalizeFieldArray
  rw [reduce_of_cells p values valid]

theorem neg_zero_iff (p : Nat) (value : Int) (valid : Cell p value) :
    (-value)%(p:Int)=0 ↔ value=0 := by
  constructor
  · intro zero
    have divided : (p:Int) ∣ -value := Int.dvd_of_emod_eq_zero zero
    have valueZero := Int.emod_eq_zero_of_dvd (dvd_neg.mp divided)
    rwa [cell_reduced p value valid] at valueZero
  · rintro rfl
    simp only [neg_zero,Int.zero_emod]

theorem python_trim (p : Nat) (values : List Int) (valid : Canonical p values) :
    trimIntegerHighZeros (python p values)=python p (trimIntegerHighZeros values) := by
  induction values with
  | nil => rfl
  | cons head rest ih =>
      have hc := valid head List.mem_cons_self
      have tail : Canonical p rest := fun value member => valid value (List.mem_cons_of_mem head member)
      change trimIntegerHighZeros (((-head)%(p:Int))::python p rest)=
        python p (if head=0 ∧ trimIntegerHighZeros rest=[] then [] else head::trimIntegerHighZeros rest)
      rw [trimIntegerHighZeros,ih tail]
      by_cases removed : head=0 ∧ trimIntegerHighZeros rest=[]
      · simp only [removed.1,removed.2,python,List.map_nil,neg_zero,Int.zero_emod,and_self,↓reduceIte]
      · have kept : ¬ ((-head)%(p:Int)=0 ∧ python p (trimIntegerHighZeros rest)=[]) := by
          simpa only [neg_zero_iff p head hc,python,List.map_eq_nil_iff] using removed
        rw [ite_eq_right kept,ite_eq_right removed]
        rfl

theorem source_array (p : Nat) (values : List Int) :
    sourceIntegerNeg p values=trimIntegerHighZeros (python p values) := by
  simp only [sourceIntegerNeg,reduceIntegerCoefficients,List.map_map,Function.comp_def,python]

theorem python_cells (p : Nat) (positive : 0<p) (values : List Int) :
    Canonical p (python p values) := by
  intro value member
  obtain ⟨original,_,same⟩ := List.mem_map.mp member
  rw [← same]
  exact modulo_cell p positive _

theorem python_eq_source (p : Nat) (positive : 0<p) (values : List Int)
    (normalized : normalizeFieldArray p values=values) :
    python p values=sourceIntegerNeg p values := by
  have cells := canonical_cells p positive values normalized
  have trimmed : trimIntegerHighZeros values=values :=
    (normalize_of_cells p values cells).symm.trans normalized
  rw [source_array,python_trim p values cells,trimmed]

theorem python_normalized (p : Nat) (positive : 0<p) (values : List Int)
    (normalized : normalizeFieldArray p values=values) :
    normalizeFieldArray p (python p values)=python p values := by
  rw [python_eq_source p positive values normalized]
  exact source_neg_canonical p values

def host (csharp : Bool) (p : Nat) (values : List Int) : List Int :=
  if csharp then sourceIntegerNeg p values else python p values

theorem host_eq_source (csharp : Bool) (p : Nat) (positive : 0<p) (values : List Int)
    (normalized : normalizeFieldArray p values=values) :
    host csharp p values=sourceIntegerNeg p values := by
  cases csharp
  · exact python_eq_source p positive values normalized
  · rfl

theorem host_length (csharp : Bool) (p : Nat) (positive : 0<p) (values : List Int)
    (normalized : normalizeFieldArray p values=values) :
    (host csharp p values).length=values.length := by
  rw [host_eq_source csharp p positive values normalized,← python_eq_source p positive values normalized]
  simp only [python,List.length_map]

theorem host_normalized (csharp : Bool) (p : Nat) (positive : 0<p) (values : List Int)
    (normalized : normalizeFieldArray p values=values) :
    normalizeFieldArray p (host csharp p values)=host csharp p values := by
  rw [host_eq_source csharp p positive values normalized]
  exact source_neg_canonical p values

theorem host_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p)
    (within : p<2^height) (values : List Int) (normalized : normalizeFieldArray p values=values)
    (bounded : values.length ≤ width) : Bounded height width (host csharp p values) := by
  apply canonical_bounded p height width within
  · exact canonical_cells p positive _ (host_normalized csharp p positive values normalized)
  · rw [host_length csharp p positive values normalized]
    exact bounded

def cost (csharp : Bool) (p : Nat) (values : List Int) : Nat :=
  (if csharp then negCost p values else (values.map (negCellCost p)).sum)+values.length+2

def budget (height width : Nat) : Nat := negBudget height width+width+2

theorem cost_bound (csharp : Bool) (p height width : Nat) (within : p<2^height)
    (values : List Int) (valid : Canonical p values) (length : values.length ≤ width) :
    cost csharp p values ≤ budget height width := by
  have work := neg_cost_bound p height within values valid
  have larger : negBudget height values.length ≤ negBudget height width :=
    Nat.add_le_add_right (Nat.mul_le_mul_right _ length) 2
  have sumBound : (values.map (negCellCost p)).sum ≤ negCost p values := by
    unfold negCost
    omega
  unfold cost budget
  cases csharp <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega

end Cryptopals.SchoofCanonicalNegationWork
