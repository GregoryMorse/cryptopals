import SEAEtaJUnit
import SEASeriesReductionWork

set_option autoImplicit false

/-! Exact divisor/multiple schedules of the handwritten E4 constructor.
Index zero represents an empty row, so the finite sum still models the
source's range starting at one. The last unused index increment is kept. -/
namespace Cryptopals.SEAEtaE4Schedule

def rowCount (precision divisor : Nat) : Nat := (precision-1)/divisor
def point (divisor index : Nat) : Nat := (index+1)*divisor
def exit (precision divisor : Nat) : Nat := (rowCount precision divisor+1)*divisor
def updates (precision : Nat) : Nat := ∑ d : Fin precision,rowCount precision d

theorem zero_row (precision : Nat) : rowCount precision 0=0 := by simp only [rowCount,Nat.div_zero]

theorem row_count_bound (precision divisor : Nat) : rowCount precision divisor ≤ precision :=
  (Nat.div_le_self (precision-1) divisor).trans (Nat.sub_le _ _)

theorem row_point_inside (precision divisor index : Nat) (positive : 0 < precision)
    (inside : index < rowCount precision divisor) : point divisor index < precision := by
  have bound := Nat.div_mul_le_self (precision-1) divisor
  have step := Nat.mul_le_mul_right divisor (show index+1 ≤ rowCount precision divisor by omega)
  unfold point rowCount at *
  omega

theorem row_exit (precision divisor : Nat) (positive : 0 < precision) (hd : 0 < divisor) :
    precision ≤ exit precision divisor ∧ exit precision divisor < precision+divisor := by
  have divided := Nat.mod_add_div (precision-1) divisor
  rw [Nat.mul_comm divisor ((precision-1)/divisor)] at divided
  have remainder := Nat.mod_lt (precision-1) hd
  simp only [exit,rowCount,Nat.add_mul,Nat.one_mul]
  omega

theorem point_strict_mono (divisor : Nat) (positive : 0 < divisor) : StrictMono (point divisor) := by
  intro i j inside
  exact Nat.mul_lt_mul_of_pos_right (show i+1 < j+1 by omega) positive

theorem point_injective (divisor : Nat) (positive : 0 < divisor) : Function.Injective (point divisor) :=
  (point_strict_mono divisor positive).injective

theorem point_positive (divisor index : Nat) (positive : 0 < divisor) : 0 < point divisor index :=
  Nat.mul_pos (Nat.succ_pos _) positive

theorem row_hits_iff (precision divisor n : Nat) (positive : 0 < precision) (hd : 0 < divisor) :
    (∃ index < rowCount precision divisor,n=point divisor index) ↔
      0 < n ∧ n < precision ∧ divisor ∣ n := by
  constructor
  · rintro ⟨index,inside,rfl⟩
    exact ⟨point_positive divisor index hd,row_point_inside precision divisor index positive inside,
      dvd_mul_left divisor (index+1)⟩
  · rintro ⟨nonzero,inside,divides⟩
    have exactDivision := Nat.div_mul_cancel divides
    have quotient : n/divisor ≤ rowCount precision divisor :=
      Nat.div_le_div_right (c := divisor) (by omega)
    have nonzeroQuotient : 0 < n/divisor := Nat.pos_of_ne_zero (by
      intro zero
      rw [zero,Nat.zero_mul] at exactDivision
      exact (Nat.ne_of_gt nonzero) exactDivision.symm)
    refine ⟨n/divisor-1,(Nat.sub_lt nonzeroQuotient (by decide : 0 < 1)).trans_le quotient,?_⟩
    unfold point
    rw [Nat.sub_add_cancel (Nat.succ_le_of_lt nonzeroQuotient),exactDivision]

theorem no_earlier_hit (divisor index earlier : Nat) (positive : 0 < divisor) (before : earlier < index) :
    point divisor earlier ≠ point divisor index := ne_of_lt (point_strict_mono divisor positive before)

theorem updates_bound (precision : Nat) : updates precision ≤ precision*precision := by
  have sum := Finset.sum_le_sum (s := (Finset.univ : Finset (Fin precision)))
    (f := fun d : Fin precision => rowCount precision d) (g := fun _ : Fin precision => precision)
    (by intro d _; exact row_count_bound precision d)
  simpa only [updates,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_id] using sum

theorem source_exit_int32 (precision divisor : Nat) (positive : 0 < precision) (hd : 0 < divisor)
    (inside : divisor < precision) (allocated : 3*precision ≤ 2147483647) :
    exit precision divisor < 2147483647 := by
  have bound := (row_exit precision divisor positive hd).2
  omega

end Cryptopals.SEAEtaE4Schedule
