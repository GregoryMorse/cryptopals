import SEAElkiesRetainedScanWork
import SEAElkiesScanPayload
import SchoofReachedSplitReport

set_option autoImplicit false
set_option Elab.async false

/-! Every actual retained Elkies failure supplies the existing split
dispatcher's complete coordinate/runtime domain. Degree reduction and
the signed constant-pair property come from the executed one-image scan. -/
namespace Cryptopals.SEAElkiesRetainedSplitDomain

open SchoofPointRuntime SchoofPreparedStartContracts SchoofWholeNormSplitWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem failure (child : Child p height width) (input : SEAElkiesRetainedScanWork.Inputs child.context)
    (generated : Generated child.context child.prepared) (state : Runtime) (valid : Valid child.context state)
    (value : SchoofPairProductWork.Value)
    (failed : (SEAElkiesRetainedScanWork.execute child.context input child.prepared state).result=.error value) :
    SchoofReachedSplitReport.Failure child value (SEAElkiesRetainedScanWork.execute child.context input child.prepared state).state := by
  have erased := SEAElkiesRetainedScanWork.result_erasure child.context input child.prepared generated state valid
  have actual := erased.symm.trans failed
  have reduced := SEAElkiesRetainedImageWork.reduced_frame child.context child.prepared generated state valid
  refine ⟨SEAElkiesScanPayload.failed_reduced child.context input.ell input.kernelLow input.kernelLead [input.a]
      _ _ reduced.2 reduced.1 value actual,
    (SEAElkiesRetainedScanWork.complete child.context input child.prepared generated state valid).1,
    SEAElkiesScanPayload.failed_query child.context input.ell input.kernelLow input.kernelLead [input.a] _ _ value actual,?_⟩
  intro raw signed
  have constant := SEAElkiesRetainedImageWork.signed_frame child.context child.prepared raw signed state valid
  exact SEAElkiesScanPayload.failed_constant child.context input.ell input.kernelLow input.kernelLead [input.a]
    _ _ constant.2 constant.1 value actual

end Cryptopals.SEAElkiesRetainedSplitDomain
