import CompressionConcreteScores
import CompressionUniqueRecovery

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionConcreteRecovery

open LZSS CompressionSuffixLayout CompressionConcreteSuffix CompressionConcreteScores
open CompressionUniqueRecovery CompressionBeam

/-- Only structural admission remains to be assembled from the per-depth
kernel certificates. No score, target-prefix survival or recovery premise
is included in this finite obligation. -/
def AllSuffixesAdmitted : Prop :=
  ∀ depth, 1 ≤ depth → depth ≤ 44 → ∀ alignment < 65, checkCell depth alignment = true

theorem exact_secret_alphabet : secret.all (fun letter => decide (letter ∈ alphabet)) = true := by
  decide +kernel

theorem secret_included : ∀ letter ∈ secret, letter ∈ alphabet := by
  intro letter present
  exact of_decide_eq_true ((List.all_eq_true.mp exact_secret_alphabet) letter present)

theorem exact_unique_next (cbc : Bool) (admitted : AllSuffixesAdmitted) :
    UniqueNext (actualScore cbc) alphabet secret := by
  intro depth within letter _ different
  have lower : 1 ≤ depth + 1 := by omega
  have upper : depth + 1 ≤ 44 := by rw [exact_layout.2.1] at within; omega
  have byte : correctByte (depth + 1) = letterAt secret depth := by
    simp only [correctByte, letterAt, byteAt, Nat.add_sub_cancel]
  have unequal : correctByte (depth + 1) ≠ letter := by
    rw [byte]
    exact Ne.symm different
  have strict := actual_score_strict cbc (depth + 1) letter lower upper unequal
    (admitted (depth + 1) lower upper)
  simpa only [CompressionRequestProfiles.candidateFor, Nat.add_sub_cancel] using strict

theorem actual_prefixes (cbc : Bool) (admitted : AllSuffixesAdmitted) (depth : Nat) (within : depth ≤ 44) :
    run (actualScore cbc) 8 alphabet depth = [secret.take depth] := by
  apply every_singleton_prefix (actualScore cbc) 8 alphabet secret (by omega)
    exact_layout.2.2.2.2.2.2.2.1 secret_included (exact_unique_next cbc admitted)
  simpa only [exact_layout.2.1] using within

theorem full_certificate_accepted (cbc : Bool) (admitted : AllSuffixesAdmitted) :
    checkCertificate (actualScore cbc) 8 alphabet secret
      (certificatesFrom (actualScore cbc) alphabet secret 0 secret.length) = true := by
  apply concrete_certificate_accepted (actualScore cbc) 8 alphabet secret (by omega)
    exact_layout.2.2.2.2.2.2.2.1 (by rw [exact_layout.2.1]; omega)
    secret_included (exact_unique_next cbc admitted)

theorem actual_recovers (cbc : Bool) (admitted : AllSuffixesAdmitted) :
    recover (actualScore cbc) 8 alphabet secret.length = some secret :=
  CompressionLengthModel.actual_manual_certificate_recovers cbc alignments
    CompressionRequestProfiles.request marker alphabet secret
    (certificatesFrom (actualScore cbc) alphabet secret 0 secret.length)
    (full_certificate_accepted cbc admitted)

theorem reference_score_recovers (cbc : Bool) (admitted : AllSuffixesAdmitted) :
    recover (CompressionLengthModel.referenceCandidateScore cbc alignments
      CompressionRequestProfiles.request marker) 8 alphabet secret.length = some secret :=
  CompressionLengthModel.reference_score_certificate_recovers cbc alignments
    CompressionRequestProfiles.request marker alphabet secret
    (certificatesFrom (actualScore cbc) alphabet secret 0 secret.length)
    (full_certificate_accepted cbc admitted)

end Cryptopals.CompressionConcreteRecovery
