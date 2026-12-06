import RSA61SelectedResidueWork
import RSA61SelectedCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Joined deterministic work through selected search, handwritten local
modular powers, and every source generalized-CRT update. Private-exponent
inversion and curve arithmetic are separate. -/
namespace Cryptopals.RSA61SearchLocalCrtWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61FindBitWork
open RSA61FullSearchBitWork
open RSA61DirectResidueCollect
open RSA61CrtEuclidCoreWork
open RSA61CrtStepWork

theorem three_phase_work_le (pairP pairQ : Prod Nat Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    [NeZero (candidate baseP pairP)] [NeZero (candidate baseQ pairQ)]
    (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
    (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ)
    (leftExponent rightExponent : Nat)
    (leftBound : leftExponent < candidate baseP pairP - 1)
    (rightBound : rightExponent < candidate baseQ pairQ - 1) :
    (fullSearch baseP poolP 5).2 + (fullSearch baseQ poolQ 2).2 +
      sieveBitWork + sieveAdministration +
      (collectBits (candidate baseP pairP) leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
      (collectBits (candidate baseQ pairQ) rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 +
      (foldStep (recordsFor leftExponent (factorList baseP pairP)) (0, 1)).2 +
      (foldStep (recordsFor rightExponent (factorList baseQ pairQ)) (0, 1)).2 +
      (foldStep [((leftExponent : Int), candidate baseP pairP - 1),
        ((rightExponent : Int), candidate baseQ pairQ - 1)] (0, 1)).2 <=
      8103411090853500 := by
  have searchLocal := RSA61SelectedResidueWork.search_and_local_work_le
    pairP pairQ foundP foundQ leftBase leftTarget rightBase rightTarget
  have crt := RSA61SelectedCrtStepWork.all_crt_step_work_le
    pairP pairQ foundP foundQ leftExponent rightExponent leftBound rightBound
  omega

end Cryptopals.RSA61SearchLocalCrtWork
