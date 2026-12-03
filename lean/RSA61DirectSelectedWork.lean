import RSA61DirectCollect
import RSA61AdmissionScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform count for the independent manual direct-log route across
both first-match selected prime candidates. -/
namespace Cryptopals.RSA61DirectSelectedWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61AdmissionScanWork
open RSA61DirectCollect

theorem factor_sum_le (factors : List Nat)
    (bounded : ∀ factor ∈ factors, factor < 60001) :
    factors.sum ≤ factors.length * 60000 := by
  induction factors with
  | nil => simp
  | cons factor rest ih =>
      have head := bounded factor (by simp)
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      simp only [List.sum_cons, List.length_cons, Nat.succ_mul]
      omega

theorem p_factor_sum_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    (factorList baseP pair).sum ≤ 540000 := by
  have work := factor_sum_le (factorList baseP pair)
    (factors_p_bounded pair inside)
  rw [factor_length_p] at work
  omega

theorem q_factor_sum_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    (factorList baseQ pair).sum ≤ 540000 := by
  have work := factor_sum_le (factorList baseQ pair)
    (factors_q_bounded pair inside)
  rw [factor_length_q] at work
  omega

theorem selected_direct_checks_le
    (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    {G H : Type} [CommGroup G] [DecidableEq G]
    [CommGroup H] [DecidableEq H]
    (leftBase leftTarget : G) (rightBase rightTarget : H) :
    (RSA61DirectCollect.collect leftBase leftTarget
      (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
    (RSA61DirectCollect.collect rightBase rightTarget
      (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
        1080000 := by
  have insideP : pairP ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using foundP)
  have insideQ : pairQ ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using foundQ)
  have p := p_factor_sum_le pairP insideP
  have q := q_factor_sum_le pairQ insideQ
  have left := RSA61DirectCollect.collect_work_le leftBase leftTarget
    (candidate baseP pairP - 1) (factorList baseP pairP)
  have right := RSA61DirectCollect.collect_work_le rightBase rightTarget
    (candidate baseQ pairQ - 1) (factorList baseQ pairQ)
  dsimp only [RSA61DirectCollect.workBound] at left right
  omega

end Cryptopals.RSA61DirectSelectedWork
