import SEAElkiesMonomialWork

set_option autoImplicit false

/-! Source-order partial accumulation. Raw integer sums retain a mass
potential for every remaining cell. Generic field sums stay canonical.
The sum bound is fixed by the original maximum number of input cells. -/
namespace Cryptopals.SEAElkiesPartialStep

open SchoofCrtStepWork

def State (reduced : Bool) (p termBits remaining sumBits : Nat) (incoming : Int) : Prop :=
  if reduced then 0 ≤ incoming ∧ incoming < p
  else incoming.natAbs+remaining*2^termBits < 2^sumBits

def sumBits (termBits capacity : Nat) : Nat := termBits+(capacity+1).size

theorem initial_state (reduced : Bool) (p termBits capacity count : Nat)
    (positive : 0 < p) (within : count ≤ capacity) :
    State reduced p termBits count (sumBits termBits capacity) 0 := by
  cases reduced
  · have bound : count < 2^(capacity+1).size :=
      (show count < capacity+1 by omega).trans (Nat.lt_size_self (capacity+1))
    have multiplied := Nat.mul_lt_mul_of_pos_left bound (Nat.two_pow_pos termBits)
    simp only [State,Bool.false_eq_true,ite_false,Int.natAbs_zero,Nat.zero_add,sumBits,pow_add]
    simpa only [Nat.mul_comm] using multiplied
  · exact ⟨by decide,by exact_mod_cast positive⟩

theorem state_bits (reduced : Bool) (p termBits remaining totalBits : Nat) (incoming : Int)
    (fieldFits : p.size ≤ totalBits) (state : State reduced p termBits remaining totalBits incoming) :
    incoming.natAbs.size ≤ totalBits := by
  cases reduced
  · change incoming.natAbs+remaining*2^termBits < 2^totalBits at state
    exact Nat.size_le.mpr ((Nat.le_add_right _ _).trans_lt state)
  · exact (canonical_bits incoming p p.size state (Nat.le_refl _)).trans fieldFits

theorem state_mono_remaining (reduced : Bool) (p termBits remaining smaller totalBits : Nat) (incoming : Int)
    (le : smaller ≤ remaining) (state : State reduced p termBits remaining totalBits incoming) :
    State reduced p termBits smaller totalBits incoming := by
  cases reduced
  · have multiplied := Nat.mul_le_mul_right (2^termBits) le
    change incoming.natAbs+remaining*2^termBits < 2^totalBits at state
    change incoming.natAbs+smaller*2^termBits < 2^totalBits
    omega
  · exact state

def add (reduced csharp : Bool) (p : Nat) (incoming term : Int) : SEAFieldScalarWork.Report :=
  if reduced then SEAFieldScalarWork.compute csharp p .add incoming term
  else ⟨incoming+term,charge incoming term+2⟩

def addBudget (reduced : Bool) (p totalBits : Nat) : Nat :=
  if reduced then SEAFieldScalarWork.budget p p.size else (2*totalBits+1)^2+2

theorem add_field (reduced csharp : Bool) (p : Nat) (positive : 0 < p) (incoming term : Int) :
    ((add reduced csharp p incoming term).value : ZMod p) = (incoming : ZMod p)+(term : ZMod p) := by
  cases reduced
  · simp only [add,Bool.false_eq_true,ite_false,Int.cast_add]
  · simpa only [add,ite_true,SEAFieldScalarWork.raw,Int.cast_add] using
      SEAFieldScalarWork.result_field csharp p positive .add incoming term

theorem add_preserves_state (reduced csharp : Bool) (p termBits remaining totalBits : Nat)
    (positive : 0 < p) (incoming term : Int)
    (state : State reduced p termBits (remaining+1) totalBits incoming)
    (bounded : term.natAbs.size ≤ termBits) :
    State reduced p termBits remaining totalBits (add reduced csharp p incoming term).value := by
  cases reduced
  · have triangle := Int.natAbs_add_le incoming term
    have next := Nat.size_le.mp bounded
    change incoming.natAbs+(remaining+1)*2^termBits < 2^totalBits at state
    rw [Nat.add_mul,Nat.one_mul] at state
    change (incoming+term).natAbs+remaining*2^termBits < 2^totalBits
    omega
  · exact SEAFieldScalarWork.result_canonical csharp p positive .add incoming term

theorem add_complete_cost (reduced csharp : Bool) (p termBits remaining totalBits : Nat)
    (positive : 0 < p) (incoming term : Int) (termFits : termBits ≤ totalBits)
    (fieldFits : p.size ≤ totalBits) (state : State reduced p termBits remaining totalBits incoming)
    (bounded : term.natAbs.size ≤ termBits)
    (canonicalTerm : reduced=true → 0 ≤ term ∧ term < p) :
    (add reduced csharp p incoming term).work ≤ addBudget reduced p totalBits := by
  cases reduced
  · have incomingBits := state_bits false p termBits remaining totalBits incoming fieldFits state
    have termBits := bounded.trans termFits
    have arithmetic := charge_bound incoming term totalBits incomingBits termBits
    change charge incoming term+2 ≤ (2*totalBits+1)^2+2
    omega
  · have incomingBits := canonical_bits incoming p p.size state (Nat.le_refl _)
    have termBits := canonical_bits term p p.size (canonicalTerm rfl) (Nat.le_refl _)
    exact SEAFieldScalarWork.complete_cost csharp p p.size positive .add incoming term incomingBits termBits

theorem sum_bits_cover_terms (termBits capacity : Nat) : termBits ≤ sumBits termBits capacity := by
  unfold sumBits
  omega

theorem sum_bits_cover_field (p termBits capacity : Nat) (termFits : p.size ≤ termBits) :
    p.size ≤ sumBits termBits capacity := termFits.trans (sum_bits_cover_terms termBits capacity)

theorem raw_add_exact (csharp : Bool) (p : Nat) (incoming term : Int) :
    (add false csharp p incoming term).value=incoming+term := rfl

theorem field_add_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (incoming term : Int) :
    0 ≤ (add true csharp p incoming term).value ∧ (add true csharp p incoming term).value < p :=
  SEAFieldScalarWork.result_canonical csharp p positive .add incoming term

end Cryptopals.SEAElkiesPartialStep
