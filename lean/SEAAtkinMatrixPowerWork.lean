import SEAAtkinMatrixWork
import SEAShortBinaryPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! The Atkin host starts with literal identity, retains the raw supplied
base, and skips its final unused square. Original cell heights, not an
assumed normalized input, price every executed matrix product. -/
namespace Cryptopals.SEAAtkinMatrixPowerWork

open SEAAtkinMatrixWork

def identity : Value := ⟨1,0,0,1⟩

def height (p inputBits : Nat) : Nat := max inputBits (max p.size 1)

def inputBits (base : Value) : Nat :=
  max base.a.natAbs.size (max base.b.natAbs.size (max base.c.natAbs.size base.d.natAbs.size))

theorem input_bounded (base : Value) : Bounded (inputBits base) base := by
  unfold Bounded inputBits
  omega

def multiply (csharp : Bool) (p : Nat) (left right : Value) : SchoofBinaryPowerWork.Step Value Unit :=
  let result := SEAAtkinMatrixWork.compute csharp p left right
  ⟨result.value,(),result.work⟩

def compute (csharp : Bool) (p : Nat) (base : Value) (exponent : Nat) : SchoofBinaryPowerWork.Report Value Unit :=
  let result := SEAShortBinaryPowerWork.loop (multiply csharp p) exponent identity base
  {result with cost := result.cost+24}

def budget (p inputBits exponentBits : Nat) : Nat :=
  SEAShortBinaryPowerWork.budget (SEAAtkinMatrixWork.budget p (height p inputBits)) exponentBits+24

theorem identity_bits (bits : Nat) (positive : 1≤bits) : Bounded bits identity := by
  simp only [Bounded,identity,Int.natAbs_one,Int.natAbs_zero,Nat.size_zero,Nat.size_one]
  omega

theorem identity_canonical (p : Nat) (large : 1<p) : Canonical p identity := by
  simp only [Canonical,identity]
  omega

theorem multiply_closed (csharp : Bool) (p inputBits : Nat) (positive : 0<p) (left right : Value)
    (hl : Bounded (height p inputBits) left) (hr : Bounded (height p inputBits) right) :
    Bounded (height p inputBits) (multiply csharp p left right).value ∧
      (multiply csharp p left right).cost≤SEAAtkinMatrixWork.budget p (height p inputBits) := by
  exact ⟨bounded_mono p.size (height p inputBits) (by unfold height; omega) _
    (result_bits csharp p positive left right),SEAAtkinMatrixWork.complete_cost csharp p _ positive left right hl hr⟩

theorem complete_cost (csharp : Bool) (p inputBits exponentBits exponent : Nat) (positive : 0<p)
    (base : Value) (bounded : Bounded inputBits base) (within : exponent.size≤exponentBits) :
    (compute csharp p base exponent).cost≤budget p inputBits exponentBits := by
  have paid := SEAShortBinaryPowerWork.complete_cost (multiply csharp p) (Bounded (height p inputBits))
    (SEAAtkinMatrixWork.budget p (height p inputBits)) exponentBits
    (multiply_closed csharp p inputBits positive) exponent within identity base
    (identity_bits _ (by unfold height; omega)) (bounded_mono _ _ (by unfold height; omega) base bounded)
  exact Nat.add_le_add_right paid 24

theorem exact_counts (csharp : Bool) (p exponent : Nat) (base : Value) :
    (compute csharp p base exponent).rounds=exponent.size ∧
      (compute csharp p base exponent).calls=exponent.size+SchoofBinaryPowerWork.ones exponent-1 :=
  ⟨SEAShortBinaryPowerWork.rounds_exact (multiply csharp p) exponent identity base,
   SEAShortBinaryPowerWork.calls_exact (multiply csharp p) exponent identity base⟩

theorem original_input_cost (csharp : Bool) (p exponent : Nat) (positive : 0<p) (base : Value) :
    (compute csharp p base exponent).cost≤budget p (inputBits base) exponent.size :=
  complete_cost csharp p (inputBits base) exponent.size exponent positive base (input_bounded base) (Nat.le_refl _)

theorem zero_exact (csharp : Bool) (p : Nat) (base : Value) :
    compute csharp p base 0=⟨identity,base,(),0,0,25⟩ := by
  simp only [compute,SEAShortBinaryPowerWork.zero_exact]

theorem one_exact (csharp : Bool) (p : Nat) (base : Value) :
    (compute csharp p base 1).value=(SEAAtkinMatrixWork.compute csharp p identity base).value ∧
      (compute csharp p base 1).base=base ∧ (compute csharp p base 1).calls=1 := by
  simp only [compute,SEAShortBinaryPowerWork.one_exact,multiply,and_self]

theorem positive_canonical (csharp : Bool) (p exponent : Nat) (positive : 0<p) (nonzero : 0<exponent) (base : Value) :
    Canonical p (compute csharp p base exponent).value :=
  SEAShortBinaryPowerWork.positive_result_property (multiply csharp p) (Canonical p)
    (result_canonical csharp p positive) exponent nonzero identity base

theorem result_canonical (csharp : Bool) (p exponent : Nat) (large : 1<p) (base : Value) :
    Canonical p (compute csharp p base exponent).value := by
  by_cases zero : exponent=0
  · subst exponent; simpa only [zero_exact] using identity_canonical p large
  · exact positive_canonical csharp p exponent (by omega) (by omega) base

theorem result_bits (csharp : Bool) (p exponent : Nat) (large : 1<p) (base : Value) :
    Bounded p.size (compute csharp p base exponent).value :=
  canonical_bits p _ (result_canonical csharp p exponent large base)

end Cryptopals.SEAAtkinMatrixPowerWork
