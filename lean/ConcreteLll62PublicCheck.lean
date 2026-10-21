import ConcreteLll62Extractor
import ConcreteChallenge60Base

set_option autoImplicit false

/-! The actual Challenge 62 public-key check is injective on canonical
private scalars because the published generator has proved exact prime order.
This consumes the separately compiled LLL replay/extractor endpoint. -/
namespace Cryptopals.ConcreteLll62PublicCheck

open ConcreteCurve ConcreteLll62Extractor

noncomputable def publicCheck (candidate : Int) : Bool := by
  classical
  exact decide (0 ≤ candidate ∧ candidate < ConcreteBiasedECDSA62.q ∧
    candidate.toNat • challenge60BasePoint =
      ConcreteBiasedECDSA62.d.toNat • challenge60BasePoint)

theorem public_check_eq_group_test_of_row (row : Array Int)
    (candidate : Int)
    (found : rowCandidate ConcreteBiasedECDSA62.q row = some candidate) :
    publicCheck candidate = decide
      (candidate.toNat • challenge60BasePoint =
        ConcreteBiasedECDSA62.d.toNat • challenge60BasePoint) := by
  classical
  have canonical := rowCandidate_canonical ConcreteBiasedECDSA62.q
    candidate row (by decide) found
  simp [publicCheck, canonical.1, canonical.2]

theorem accepts_actual :
    publicCheck ConcreteBiasedECDSA62.d = true := by
  classical
  simp [publicCheck]
  decide

theorem rejects_wrong (candidate : Int)
    (accepted : publicCheck candidate = true) :
    candidate = ConcreteBiasedECDSA62.d := by
  classical
  have checked : 0 ≤ candidate ∧
      candidate < ConcreteBiasedECDSA62.q ∧
      candidate.toNat • challenge60BasePoint =
        ConcreteBiasedECDSA62.d.toNat • challenge60BasePoint := by
    simpa only [publicCheck, decide_eq_true_eq] using accepted
  have candidateBound : candidate.toNat < challenge60Order := by
    have cast : (candidate.toNat : Int) = candidate :=
      Int.toNat_of_nonneg checked.1
    change candidate.toNat < 29246302889428143187362802287225875743
    have lt : candidate < (29246302889428143187362802287225875743 : Int) := by
      simpa only [ConcreteBiasedECDSA62.q] using checked.2.1
    omega
  have secretBound : ConcreteBiasedECDSA62.d.toNat < challenge60Order := by
    decide
  have injective : Set.InjOn
      (fun n : Nat => n • challenge60BasePoint)
      (Set.Iio challenge60Order) := by
    simpa [challenge60_base_exact_order] using
      (nsmul_injOn_Iio_addOrderOf (x := challenge60BasePoint))
  have equal := injective candidateBound secretBound checked.2.2
  have cast : (candidate.toNat : Int) = candidate :=
    Int.toNat_of_nonneg checked.1
  calc
    candidate = (candidate.toNat : Int) := cast.symm
    _ = (ConcreteBiasedECDSA62.d.toNat : Int) := congrArg Int.ofNat equal
    _ = ConcreteBiasedECDSA62.d := by decide

theorem official_extractor_recovers :
    firstVerified ConcreteBiasedECDSA62.q officialRows publicCheck =
      some ConcreteBiasedECDSA62.d := by
  exact ConcreteLll62Extractor.official_extractor_recovers publicCheck
    accepts_actual rejects_wrong

end Cryptopals.ConcreteLll62PublicCheck
