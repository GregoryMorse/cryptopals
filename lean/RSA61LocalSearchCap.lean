import RSA61FindWork
import FactoredPowerReconstruction

set_option autoImplicit false
set_option Elab.async false

/-! Numerical cap for the counted projected-log loop at every selected
pair. This counts abstract baby/giant table steps, not their bit work. -/
namespace Cryptopals.RSA61LocalSearchCap

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61AdmissionScanWork
open RSA61FindWork

theorem factor_search_work_le (factors : List Nat)
    (bounded : ∀ factor ∈ factors, factor < 60001) :
    FactoredPowerReconstruction.workBound factors ≤ factors.length * 492 := by
  induction factors with
  | nil => simp [FactoredPowerReconstruction.workBound]
  | cons factor rest ih =>
      have headBound := bounded factor (by simp)
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      have root : (factor - 1).sqrt < 246 := Nat.sqrt_lt.mpr (by omega)
      simp only [FactoredPowerReconstruction.workBound, List.map_cons,
        List.sum_cons, List.length_cons, Nat.succ_mul] at *
      omega

theorem p_local_work_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    FactoredPowerReconstruction.workBound (factorList baseP pair) ≤ 4428 := by
  have work := factor_search_work_le (factorList baseP pair)
    (factors_p_bounded pair inside)
  rw [factor_length_p] at work
  omega

theorem q_local_work_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    FactoredPowerReconstruction.workBound (factorList baseQ pair) ≤ 4428 := by
  have work := factor_search_work_le (factorList baseQ pair)
    (factors_q_bounded pair inside)
  rw [factor_length_q] at work
  omega

theorem selected_stage_work_le (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ) :
    pSearchCounted.2 + qSearchCounted.2 + RSA61SieveWork.sieveWork +
      FactoredPowerReconstruction.workBound (factorList baseP pairP) +
      FactoredPowerReconstruction.workBound (factorList baseQ pairQ) ≤
        20341152152 := by
  have insideP : pairP ∈ pairScan poolP :=
    List.mem_of_find?_eq_some (by simpa only [firstP] using foundP)
  have insideQ : pairQ ∈ pairScan poolQ :=
    List.mem_of_find?_eq_some (by simpa only [firstQ] using foundQ)
  have search := both_search_work_le
  have p := p_local_work_le pairP insideP
  have q := q_local_work_le pairQ insideQ
  omega

/-- The selected source scan and both actual counted local collections fit
inside the same stage cap. The units remain distinct abstract operation
counts, so this is not yet a complete bit-work statement. -/
theorem selected_stage_actual_work_le
    (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    {G H : Type} [CommGroup G] [DecidableEq G]
    [CommGroup H] [DecidableEq H]
    (leftBase leftTarget : G) (rightBase rightTarget : H) :
    pSearchCounted.2 + qSearchCounted.2 + RSA61SieveWork.sieveWork +
      (FactoredPowerReconstruction.collect leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
      (FactoredPowerReconstruction.collect rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 ≤
        20341152152 := by
  have stage := selected_stage_work_le pairP pairQ foundP foundQ
  have left := FactoredPowerReconstruction.collection_cost_le leftBase leftTarget
    (candidate baseP pairP - 1) (factorList baseP pairP)
  have right := FactoredPowerReconstruction.collection_cost_le rightBase rightTarget
    (candidate baseQ pairQ - 1) (factorList baseQ pairQ)
  omega

end Cryptopals.RSA61LocalSearchCap
