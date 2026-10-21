import SEAEtaExceptionalScale

/-! The eta generator's finite search for the least positive multiplier s
and its pole order v. The host searches s = 1,...,12 for
`12 ∣ s*(ell-1)` and sets `v = s*(ell-1)/12`. -/

namespace Cryptopals.SEAEtaParameters

private theorem twelve_witness (ell : Nat) :
    ∃ k : Nat, ((k+1)*(ell-1)) % 12 = 0 := by
  refine ⟨11, ?_⟩
  simp

def sourceS (ell : Nat) : Nat :=
  Nat.find (twelve_witness ell) + 1

def sourceV (ell : Nat) : Nat :=
  sourceS ell * (ell-1) / 12

theorem source_s_positive (ell : Nat) : 0 < sourceS ell := by
  unfold sourceS
  omega

theorem source_s_divisible (ell : Nat) :
    (sourceS ell * (ell-1)) % 12 = 0 := by
  exact Nat.find_spec (twelve_witness ell)

theorem source_s_le_twelve (ell : Nat) : sourceS ell ≤ 12 := by
  have witness : ((11+1)*(ell-1)) % 12 = 0 := by simp
  have least : Nat.find (twelve_witness ell) ≤ 11 := Nat.find_le witness
  unfold sourceS
  omega

theorem source_s_minimal (ell t : Nat)
    (positive : 0 < t) (divisible : (t*(ell-1)) % 12 = 0) :
    sourceS ell ≤ t := by
  have previous : t-1+1 = t := by omega
  have candidate : ((t-1+1)*(ell-1)) % 12 = 0 := by
    rw [previous]
    exact divisible
  have least : Nat.find (twelve_witness ell) ≤ t-1 :=
    Nat.find_le candidate
  unfold sourceS
  omega

theorem source_v_pole_identity (ell : Nat) :
    12 * sourceV ell = sourceS ell * (ell-1) := by
  have divisible := source_s_divisible ell
  unfold sourceV
  omega

end Cryptopals.SEAEtaParameters
