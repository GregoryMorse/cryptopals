import CompressionSuffixAdmissionAll
import CompressionConcreteRecovery

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionFinalRecovery

open CompressionSuffixLayout CompressionConcreteScores CompressionConcreteRecovery CompressionBeam

theorem all_suffixes_admitted : AllSuffixesAdmitted :=
  CompressionSuffixAdmissionAll.exact_all

theorem every_prefix (cbc : Bool) (depth : Nat) (within : depth ≤ 44) :
    run (actualScore cbc) 8 alphabet depth = [secret.take depth] :=
  actual_prefixes cbc all_suffixes_admitted depth within

theorem complete_certificate_accepted (cbc : Bool) :
    checkCertificate (actualScore cbc) 8 alphabet secret
      (CompressionUniqueRecovery.certificatesFrom (actualScore cbc) alphabet secret 0 secret.length) = true :=
  full_certificate_accepted cbc all_suffixes_admitted

theorem both_length_channels_recover (cbc : Bool) :
    recover (actualScore cbc) 8 alphabet secret.length = some secret :=
  actual_recovers cbc all_suffixes_admitted

theorem reference_scores_recover (cbc : Bool) :
    recover (CompressionLengthModel.referenceCandidateScore cbc alignments
      CompressionRequestProfiles.request marker) 8 alphabet secret.length = some secret :=
  reference_score_recovers cbc all_suffixes_admitted

theorem wrong_or_none_impossible (cbc : Bool) :
    ¬(recover (actualScore cbc) 8 alphabet secret.length ≠ some secret) := by
  rw [both_length_channels_recover]
  exact not_not_intro rfl

end Cryptopals.CompressionFinalRecovery
