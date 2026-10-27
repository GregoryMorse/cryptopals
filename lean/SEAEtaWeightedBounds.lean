import SEAEtaQuotientBounds

set_option autoImplicit false

/-! Unreduced weighted power-sum cells. Both the ordinary and exceptional
products and every source partial sum are bounded before normalization.
The exceptional coefficient is the actual precision-one binary power. -/
namespace Cryptopals.SEAEtaWeightedBounds

open SEASeriesReductionWork SEASeriesPowerSchedule

def weight (ell v stage : Nat) : Nat := stage*v/ell
def source (ell v stage n : Nat) : Nat := ell*n+(stage*v)%ell
def tailIndex (ell v stage n : Nat) : Nat := n-(weight ell v stage+stage*v)
def entered (ell v stage n : Nat) : Prop := weight ell v stage+stage*v≤n
instance (ell v stage n : Nat) : Decidable (entered ell v stage n) := inferInstanceAs (Decidable (_≤_))

def scalarReport (context : Context) (ell s stage : Nat) : SEASeriesPowerWork.Report :=
  SEASeriesPowerWork.compute context [(ell : Int)] 1 (s*stage)
def scalar (context : Context) (ell s stage : Nat) : Int := (scalarReport context ell s stage).values.getD 0 0
def scalarBits (context : Context) (ell s stage : Nat) : Nat :=
  height context 1 (seedHeight context ell.size) (s*stage).size

def ordinary (ell v stage n : Nat) (first : List Int) : Int := (ell : Int)*first.getD (source ell v stage n) 0
def exceptional (context : Context) (ell s v stage n : Nat) (second : List Int) : Int :=
  scalar context ell s stage*second.getD (tailIndex ell v stage n) 0
def raw (context : Context) (ell s v stage n : Nat) (first second : List Int) : Int :=
  ordinary ell v stage n first+
    if entered ell v stage n then exceptional context ell s v stage n second else 0
def rawPrefix (context : Context) (ell s v stage n completed : Nat) (first second : List Int) : Int :=
  if completed=0 then 0 else if completed=1 then ordinary ell v stage n first else raw context ell s v stage n first second
def values (context : Context) (ell s v stage precision : Nat) (first second : List Int) : List Int :=
  List.ofFn (fun n : Fin precision => normalize context (raw context ell s v stage n first second))

def rawBits (context : Context) (ell s stage firstBits secondBits : Nat) : Nat :=
  max (ell.size+firstBits) (scalarBits context ell s stage+secondBits)+1

theorem scalar_input_bounds (ell : Nat) : Bounded [(ell : Int)] ell.size := by
  intro value member
  obtain rfl := List.mem_singleton.mp member
  simp only [Int.natAbs_natCast,le_refl]

theorem scalar_bounds (context : Context) (ell s stage : Nat) : (scalar context ell s stage).natAbs.size≤scalarBits context ell s stage :=
  getD_bits _ _ _ (SEASeriesPowerWork.output_bounds context _ 1 (s*stage) ell.size (scalar_input_bounds ell))

theorem scalar_length (context : Context) (ell s stage : Nat) : (scalarReport context ell s stage).values.length=1 :=
  SEASeriesPowerWork.output_length context _ 1 (s*stage) (by decide)

theorem scalar_cost (context : Context) (ell s stage : Nat) :
    (scalarReport context ell s stage).work≤SEASeriesPowerWork.entryBudget context 1 (s*stage) ell.size :=
  SEASeriesPowerWork.complete_cost context _ 1 (s*stage) ell.size (scalar_input_bounds ell)

theorem scalar_linear_bits (context : Context) (ell s stage : Nat) (positive : 0<s*stage) :
    (scalar context ell s stage).natAbs.size≤2*(s*stage)*(seedHeight context ell.size+1) := by
  have bounded := SEASeriesPowerWork.integer_output_linear context [(ell : Int)] 1 (s*stage) ell.size positive (scalar_input_bounds ell)
  simpa only [Nat.size_one,scalarReport,scalar] using getD_bits _ _ 0 bounded

theorem scalar_modular_bits (context : Context) (ell s stage p : Nat) (mode : context.modulus=some p) :
    (scalar context ell s stage).natAbs.size≤seedHeight context ell.size :=
  getD_bits _ _ _ (SEASeriesPowerWork.modular_output_bounds context _ 1 (s*stage) ell.size p mode (scalar_input_bounds ell))

theorem signed_add_bits (left right : Int) (bits : Nat)
    (hl : left.natAbs.size≤bits) (hr : right.natAbs.size≤bits) :
    (left+right).natAbs.size≤bits+1 := by
  have a := Nat.size_le.mp hl
  have b := Nat.size_le.mp hr
  have triangle := Int.natAbs_add_le left right
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

theorem ordinary_bits (ell v stage n firstBits : Nat) (first : List Int) (bounded : Bounded first firstBits) :
    (ordinary ell v stage n first).natAbs.size≤ell.size+firstBits := by
  exact SchoofCrtStepWork.signed_product_bits _ _ _ _ (by simp only [Int.natAbs_natCast,le_refl]) (getD_bits _ _ _ bounded)

theorem exceptional_bits (context : Context) (ell s v stage n secondBits : Nat) (second : List Int)
    (bounded : Bounded second secondBits) :
    (exceptional context ell s v stage n second).natAbs.size≤scalarBits context ell s stage+secondBits :=
  SchoofCrtStepWork.signed_product_bits _ _ _ _ (scalar_bounds context ell s stage) (getD_bits _ _ _ bounded)

theorem raw_bits (context : Context) (ell s v stage n firstBits secondBits : Nat) (first second : List Int)
    (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    (raw context ell s v stage n first second).natAbs.size≤rawBits context ell s stage firstBits secondBits := by
  have a := ordinary_bits ell v stage n firstBits first hf
  have b := exceptional_bits context ell s v stage n secondBits second hr
  unfold raw rawBits
  split
  · exact signed_add_bits _ _ _ (a.trans (Nat.le_max_left _ _)) (b.trans (Nat.le_max_right _ _))
  · simp only [add_zero]
    omega

theorem every_prefix_bits (context : Context) (ell s v stage n completed firstBits secondBits : Nat) (first second : List Int)
    (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    (rawPrefix context ell s v stage n completed first second).natAbs.size≤rawBits context ell s stage firstBits secondBits := by
  have a := ordinary_bits ell v stage n firstBits first hf
  have final := raw_bits context ell s v stage n firstBits secondBits first second hf hr
  unfold rawPrefix
  split
  · simp only [Int.natAbs_zero,Nat.size_zero,Nat.zero_le]
  · split
    · unfold rawBits; omega
    · exact final

theorem output_length (context : Context) (ell s v stage precision : Nat) (first second : List Int) :
    (values context ell s v stage precision first second).length=precision := List.length_ofFn

theorem coefficient (context : Context) (ell s v stage precision n : Nat) (first second : List Int) (inside : n<precision) :
    (values context ell s v stage precision first second).getD n 0=normalize context (raw context ell s v stage n first second) := by
  rw [List.getD_eq_getElem _ _ (by rw [output_length]; exact inside)]
  exact List.getElem_ofFn _

theorem output_bounds (context : Context) (ell s v stage precision firstBits secondBits : Nat) (first second : List Int)
    (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    Bounded (values context ell s v stage precision first second) (outputBits context (rawBits context ell s stage firstBits secondBits)) := by
  intro value member
  obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
  exact SEASeriesReductionWork.output_bits context _ _ (raw_bits context ell s v stage n firstBits secondBits first second hf hr)

theorem integer_coefficient (context : Context) (ell s v stage precision n : Nat) (first second : List Int)
    (mode : context.modulus=none) (inside : n<precision) :
    (values context ell s v stage precision first second).getD n 0=raw context ell s v stage n first second := by
  rw [coefficient context ell s v stage precision n first second inside,integer_exact context _ mode]

theorem modular_coefficient (context : Context) (ell s v stage precision n p : Nat) (first second : List Int)
    (mode : context.modulus=some p) (inside : n<precision) :
    (values context ell s v stage precision first second).getD n 0=(raw context ell s v stage n first second)%(p : Int) := by
  rw [coefficient context ell s v stage precision n first second inside,modular_exact context _ p mode]

theorem exceptional_read_inside (ell v stage precision n : Nat) (inside : n<precision) : tailIndex ell v stage n<precision :=
  (Nat.sub_le _ _).trans_lt inside

theorem ordinary_read_inside (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    source ell v stage n<ell*precision := by
  have remainder := Nat.mod_lt (stage*v) positive
  unfold source
  nlinarith

end Cryptopals.SEAEtaWeightedBounds
