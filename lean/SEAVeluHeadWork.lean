import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! The three actual conditional head reads:
The first read is unconditional only after the public length guard. The
other two skip normalization when their coefficients do not exist. -/
namespace Cryptopals.SEAVeluHeadWork

open SchoofCrtStepWork SEAFieldScalarWork

def degree (kernel : List Int) : Nat := kernel.length-1

def guardWork (guarded : Bool) (d offset : Nat) : Nat := if guarded then charge d offset+3 else 0

def load (csharp guarded : Bool) (p offset : Nat) (kernel : List Int) : Report :=
  let d := degree kernel
  if guarded=true ∧ d<offset then ⟨0,guardWork guarded d offset+2⟩ else
    let incoming := kernel.getD (d-offset) 0
    ⟨normalize csharp p incoming,
      guardWork guarded d offset+charge d offset+normalizeCost csharp p incoming+4⟩

def controlBudget (length : Nat) : Nat := (2*((length+3).size+2)+1)^2

def budget (p bits length : Nat) : Nat := normalizeBudget p bits+2*controlBudget length+9

theorem lookup_bits (kernel : List Int) (bits index : Nat) (bounded : SEASeriesReductionWork.Bounded kernel bits) :
    (kernel.getD index 0).natAbs.size ≤ bits := by
  by_cases inside : index<kernel.length
  · rw [List.getD_eq_getElem kernel 0 inside]
    exact bounded _ (List.getElem_mem inside)
  · rw [List.getD_eq_default (n := index) kernel 0 (by omega)]
    simp

theorem guard_cost (guarded : Bool) (kernel : List Int) (offset : Nat) (within : offset ≤ 3) :
    guardWork guarded (degree kernel) offset ≤ controlBudget kernel.length+3 := by
  have bounded := charge_bound (degree kernel) offset ((kernel.length+3).size+2)
    (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (show degree kernel ≤ kernel.length+3 by unfold degree; omega); omega)
    (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (show offset ≤ kernel.length+3 by omega); omega)
  cases guarded <;> simp only [guardWork,Bool.false_eq_true,ite_false,ite_true]
  · omega
  · unfold controlBudget
    omega

theorem complete_cost (csharp guarded : Bool) (p bits offset : Nat) (positive : 0<p) (within : offset ≤ 3)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel bits) :
    (load csharp guarded p offset kernel).work ≤ budget p bits kernel.length := by
  have comparison : charge (degree kernel) offset ≤ controlBudget kernel.length := by
    exact charge_bound (degree kernel) offset ((kernel.length+3).size+2)
      (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (show degree kernel ≤ kernel.length+3 by unfold degree; omega); omega)
      (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (show offset ≤ kernel.length+3 by omega); omega)
  have guardBound := guard_cost guarded kernel offset within
  have normal := normalize_complete_cost csharp p bits positive (kernel.getD (degree kernel-offset) 0)
    (lookup_bits kernel bits (degree kernel-offset) bounded)
  dsimp only [load]
  split <;> dsimp only <;> unfold budget <;> omega

theorem canonical (csharp guarded : Bool) (p offset : Nat) (positive : 0<p) (kernel : List Int) :
    0 ≤ (load csharp guarded p offset kernel).value ∧ (load csharp guarded p offset kernel).value<p := by
  by_cases skipped : guarded=true ∧ degree kernel<offset
  · simp only [load,ite_eq_left skipped]
    exact ⟨le_refl _,by exact_mod_cast positive⟩
  · simp only [load,ite_eq_right skipped]
    exact normalize_canonical csharp p positive _

theorem result_bits (csharp guarded : Bool) (p offset : Nat) (positive : 0<p) (kernel : List Int) :
    (load csharp guarded p offset kernel).value.natAbs.size ≤ p.size :=
  canonical_bits _ p p.size (canonical csharp guarded p offset positive kernel) (Nat.le_refl _)

theorem result_field (csharp guarded : Bool) (p offset : Nat) (positive : 0<p) (kernel : List Int) :
    ((load csharp guarded p offset kernel).value : ZMod p)=
      if guarded=true ∧ degree kernel<offset then 0 else (kernel.getD (degree kernel-offset) 0 : ZMod p) := by
  by_cases skipped : guarded=true ∧ degree kernel<offset
  · simp only [load,ite_eq_left skipped,Int.cast_zero]
  · simp only [load,ite_eq_right skipped]
    exact normalize_field csharp p positive _

theorem host_agreement (guarded : Bool) (p offset : Nat) (positive : 0<p) (kernel : List Int) :
    (load false guarded p offset kernel).value=(load true guarded p offset kernel).value := by
  dsimp only [load]
  split
  · rfl
  · exact normalization_host_agreement p positive _

theorem native_index (kernel : List Int) (offset : Nat) (positive : 1 ≤ offset) (present : offset ≤ degree kernel) :
    degree kernel-offset<kernel.length ∧ degree kernel-offset+offset=degree kernel := by
  unfold degree at *
  omega

end Cryptopals.SEAVeluHeadWork
