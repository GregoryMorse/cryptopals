import CompressionBeam
import CompressionScore
import LZSSWire

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionLengthModel

open CompressionBeam

/-- The public request assembler is a parameter: the theorem applies to
every exact byte assembler, without a randomness or compression-bias law. -/
def rawProfile (alignments : List Word) (request : Word → Word) (marker candidate : Word) : List Nat :=
  alignments.map fun alignment => (LZSS.compress (request (alignment ++ marker ++ candidate))).length

def lengthProfile (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) : List Nat :=
  (rawProfile alignments request marker candidate).map fun length =>
    if cbc then CompressionOracle.paddedLength length else length

def manualCandidateScore (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) : List Nat :=
  CompressionScore.manualScore (lengthProfile cbc alignments request marker candidate)

def referenceCandidateScore (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) : List Nat :=
  CompressionScore.referenceScore (lengthProfile cbc alignments request marker candidate)

theorem candidate_score_routes_agree (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) :
    manualCandidateScore cbc alignments request marker candidate =
      referenceCandidateScore cbc alignments request marker candidate :=
  CompressionScore.score_routes_agree _

theorem profile_count (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) :
    (lengthProfile cbc alignments request marker candidate).length = alignments.length := by
  simp [lengthProfile, rawProfile]

theorem complete_score_width (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker candidate : Word) (count : alignments.length = 65) :
    (manualCandidateScore cbc alignments request marker candidate).length = 67 := by
  apply CompressionScore.score_width
  rw [profile_count, count]

theorem actual_cbc_length (input : Word) :
    (Cryptopals.PKCS7.padded 16 (LZSS.compress input)).length =
      CompressionOracle.paddedLength (LZSS.compress input).length :=
  CompressionOracle.cbc_padding_exact_length _

theorem actual_stream_length (input pad : Word) (same : pad.length = (LZSS.compress input).length) :
    (CompressionOracle.otpEncrypt (LZSS.compress input) pad).length = (LZSS.compress input).length :=
  CompressionOracle.otp_preserves_length _ _ same.symm

/-- A checked certificate supplies the finite score/rank and completion
conditions for the actual manual compressed-length function. -/
theorem actual_manual_certificate_recovers (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker alphabet target : Word) (certificates : List (StageCertificate (List Nat)))
    (accepted : checkCertificate (manualCandidateScore cbc alignments request marker) 8
      alphabet target certificates = true) :
    recover (manualCandidateScore cbc alignments request marker) 8 alphabet target.length = some target :=
  certificate_recovers _ 8 alphabet target certificates accepted

theorem reference_score_certificate_recovers (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker alphabet target : Word) (certificates : List (StageCertificate (List Nat)))
    (accepted : checkCertificate (manualCandidateScore cbc alignments request marker) 8
      alphabet target certificates = true) :
    recover (referenceCandidateScore cbc alignments request marker) 8 alphabet target.length = some target := by
  have scoreEquality : referenceCandidateScore cbc alignments request marker =
      manualCandidateScore cbc alignments request marker := by
    funext candidate
    exact (candidate_score_routes_agree cbc alignments request marker candidate).symm
  rw [scoreEquality]
  exact actual_manual_certificate_recovers cbc alignments request marker alphabet target certificates accepted

theorem actual_query_cap (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker alphabet : Word) (letters : alphabet.length = 65) (count : Nat) :
    queryCost (manualCandidateScore cbc alignments request marker) 8 alphabet 65 count [[]] ≤ count * 33800 :=
  source_query_cap _ alphabet letters count

end Cryptopals.CompressionLengthModel
