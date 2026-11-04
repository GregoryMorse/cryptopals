import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! One literal residual update: multiply first, subtract the unreduced
product, then normalize once. Both hosts execute the product even if it is
zero. Original operand bits bound the unreduced product and signed raw
difference; no measured intermediate is an input hypothesis. -/
namespace Cryptopals.SEAKernelResidualRow

open SchoofCrtStepWork

structure Report where
  value : Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (incoming pivot entry : Int) : Report :=
  let product := pivot*entry
  let raw := incoming-product
  ⟨SEAFieldScalarWork.normalize csharp p raw,
    charge pivot entry+charge incoming product+SEAFieldScalarWork.normalizeCost csharp p raw+6⟩

def budget (p bits : Nat) : Nat := 2*(4*bits+1)^2+SEAFieldScalarWork.normalizeBudget p (2*bits+1)+6

theorem raw_bits (incoming pivot entry : Int) (bits : Nat)
    (hi : incoming.natAbs.size ≤ bits) (hp : pivot.natAbs.size ≤ bits) (he : entry.natAbs.size ≤ bits) :
    (pivot*entry).natAbs.size ≤ 2*bits ∧ (incoming-pivot*entry).natAbs.size ≤ 2*bits+1 := by
  have product := signed_product_bits pivot entry bits bits hp he
  have difference := SEAFieldScalarWork.sum_bits incoming (-(pivot*entry)) (2*bits)
    (by omega) (by simpa only [Int.natAbs_neg,two_mul] using product)
  exact ⟨by simpa only [two_mul] using product,difference⟩

theorem complete_cost (csharp : Bool) (p bits : Nat) (positive : 0<p) (incoming pivot entry : Int)
    (hi : incoming.natAbs.size ≤ bits) (hp : pivot.natAbs.size ≤ bits) (he : entry.natAbs.size ≤ bits) :
    (compute csharp p incoming pivot entry).work ≤ budget p bits := by
  have raw := raw_bits incoming pivot entry bits hi hp he
  have product := charge_bound pivot entry (2*bits) (by omega) (by omega)
  have subtract := charge_bound incoming (pivot*entry) (2*bits) (by omega) raw.1
  have width : 2*(2*bits)+1=4*bits+1 := by omega
  rw [width] at product subtract
  have normalized := SEAFieldScalarWork.normalize_complete_cost csharp p (2*bits+1) positive _ raw.2
  change charge pivot entry+charge incoming (pivot*entry)+SEAFieldScalarWork.normalizeCost csharp p (incoming-pivot*entry)+6 ≤ _
  unfold budget
  omega

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (incoming pivot entry : Int) :
    0 ≤ (compute csharp p incoming pivot entry).value ∧ (compute csharp p incoming pivot entry).value<p :=
  SEAFieldScalarWork.normalize_canonical csharp p positive _

theorem result_field (csharp : Bool) (p : Nat) (positive : 0<p) (incoming pivot entry : Int) :
    ((compute csharp p incoming pivot entry).value : ZMod p)=(incoming : ZMod p)-(pivot : ZMod p)*(entry : ZMod p) := by
  rw [show (compute csharp p incoming pivot entry).value=SEAFieldScalarWork.normalize csharp p (incoming-pivot*entry) from rfl,
    SEAFieldScalarWork.normalize_field csharp p positive]
  simp only [Int.cast_sub,Int.cast_mul]

theorem host_values_agree (p : Nat) (positive : 0<p) (incoming pivot entry : Int) :
    (compute false p incoming pivot entry).value=(compute true p incoming pivot entry).value :=
  SEAFieldScalarWork.normalization_host_agreement p positive _

end Cryptopals.SEAKernelResidualRow
