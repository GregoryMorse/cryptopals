import SEASeriesScale59
import SEAElkiesHostTargetCells

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Weight covariance of the literal finite ODE array. The full stored
row, including its future zero cells, scales by q^n at index n. This is
an identity of the source recurrence, independent of division acceptance. -/
namespace Cryptopals.SEAHostArrayScale59

open SEASeriesScale59 SEAElkiesOdeArrayModel SEAElkiesHostTargetCells

variable {F : Type*} [Field F]

theorem host_next_scale (q : F) (u : ℕ → F) (a b : F) (n : ℕ) (large : 2≤n) :
    hostNext (dilate q u) (q^2*a) (q^3*b) n=q^n*hostNext u a b n := by
  have squareScale : (∑ i ∈ Finset.range (n-1),
      (((i+1:ℕ):F)-1)*dilate q u (i+1)*
        (((n-(i+1):ℕ):F)-1)*dilate q u (n-(i+1)))=
      q^n*(∑ i ∈ Finset.range (n-1),
        (((i+1:ℕ):F)-1)*u (i+1)*(((n-(i+1):ℕ):F)-1)*u (n-(i+1))) := by
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro i member
    have within := Finset.mem_range.mp member
    have powers : q^(i+1)*q^(n-(i+1))=q^n := by
      rw [← pow_add, Nat.add_sub_of_le (by omega)]
    unfold dilate
    calc
      _ = (q^(i+1)*q^(n-(i+1)))*
          ((((i+1:ℕ):F)-1)*u (i+1)*(((n-(i+1):ℕ):F)-1)*u (n-(i+1))) := by ring
      _ = _ := by rw [powers]
  have cubeScale : (∑ i ∈ Finset.range (n+1), ∑ j ∈ Finset.range (n-i+1),
      dilate q u i*dilate q u j*dilate q u (n-i-j))=
      q^n*(∑ i ∈ Finset.range (n+1), ∑ j ∈ Finset.range (n-i+1),
        u i*u j*u (n-i-j)) := by
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro i member
    have iWithin := Finset.mem_range.mp member
    rw [Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro j jMember
    have jWithin := Finset.mem_range.mp jMember
    have powers : q^i*q^j*q^(n-i-j)=q^n := by
      rw [← pow_add, ← pow_add]
      congr 1
      omega
    unfold dilate
    calc
      _ = (q^i*q^j*q^(n-i-j))*(u i*u j*u (n-i-j)) := by ring
      _ = _ := by rw [powers]
  have aScale : (q^2*a)*dilate q u (n-2)=q^n*(a*u (n-2)) := by
    have powers : q^2*q^(n-2)=q^n := by rw [← pow_add, Nat.add_sub_of_le large]
    unfold dilate
    calc
      _ = (q^2*q^(n-2))*(a*u (n-2)) := by ring
      _ = _ := by rw [powers]
  have bScale : (if n=3 then q^3*b else 0)=q^n*(if n=3 then b else 0) := by
    split_ifs with equal
    · rw [equal]
    · ring
  unfold hostNext
  rw [squareScale, cubeScale, aScale, bScale]
  ring

theorem host_rows_scale (q a b : F) (m n : ℕ) :
    hostRows (q^2*a) (q^3*b) m n=q^n*hostRows a b m n := by
  induction m generalizing n with
  | zero =>
    by_cases zero : n=0
    · subst n; simp [hostRows]
    · simp [hostRows, zero]
  | succ m ih =>
    have previous : hostRows (q^2*a) (q^3*b) m=dilate q (hostRows a b m) := funext ih
    rw [hostRows, previous, host_next_scale q _ a b (m+2) (by omega)]
    by_cases here : n=m+2
    · subst n
      simp only [Function.update_self, hostRows]
    · simp only [Function.update_of_ne here, dilate, hostRows]

theorem host_curve_coefficient_scale (q a b : F) (d n : ℕ) :
    hostCurveCoefficient (q^2*a) (q^3*b) d n=q^(n+1)*hostCurveCoefficient a b d n := by
  exact host_rows_scale q a b (d-1) (n+1)

end Cryptopals.SEAHostArrayScale59
