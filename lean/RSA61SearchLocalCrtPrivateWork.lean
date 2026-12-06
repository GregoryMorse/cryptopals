import RSA61SearchLocalCrtWork
import RSA61PrivateInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! Four source-shaped deterministic phases for the selected RSA key:
candidate search, direct local logs, generalized CRT, and manual private
exponent inversion. The final curve/signature arithmetic is separate. -/
namespace Cryptopals.RSA61SearchLocalCrtPrivateWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61FindBitWork
open RSA61FullSearchBitWork
open RSA61DirectResidueCollect
open RSA61CrtEuclidCoreWork
open RSA61CrtStepWork
open RSA61PrivateInverseWork

theorem four_phase_work_le (pairP pairQ : Prod Nat Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    [NeZero (candidate baseP pairP)] [NeZero (candidate baseQ pairQ)]
    (leftBase leftTarget : (ZMod (candidate baseP pairP))ˣ)
    (rightBase rightTarget : (ZMod (candidate baseQ pairQ))ˣ)
    (leftExponent rightExponent exponent : Nat)
    (leftBound : leftExponent < candidate baseP pairP - 1)
    (rightBound : rightExponent < candidate baseQ pairQ - 1)
    (canonical : exponent <
      period (candidate baseP pairP) (candidate baseQ pairQ)) :
    (fullSearch baseP poolP 5).2 + (fullSearch baseQ poolQ 2).2 +
      sieveBitWork + sieveAdministration +
      (collectBits (candidate baseP pairP) leftBase leftTarget
        (candidate baseP pairP - 1) (factorList baseP pairP)).2 +
      (collectBits (candidate baseQ pairQ) rightBase rightTarget
        (candidate baseQ pairQ - 1) (factorList baseQ pairQ)).2 +
      (foldStep (recordsFor leftExponent (factorList baseP pairP)) (0, 1)).2 +
      (foldStep (recordsFor rightExponent (factorList baseQ pairQ)) (0, 1)).2 +
      (foldStep [((leftExponent : Int), candidate baseP pairP - 1),
        ((rightExponent : Int), candidate baseQ pairQ - 1)] (0, 1)).2 +
      EuclidInverseWork.wrapperCost exponent
        (period (candidate baseP pairP) (candidate baseQ pairQ)) <=
      8103411901684137 := by
  have three := RSA61SearchLocalCrtWork.three_phase_work_le
    pairP pairQ foundP foundQ leftBase leftTarget rightBase rightTarget
    leftExponent rightExponent leftBound rightBound
  have inverse := selected_private_inverse_work_le
    pairP pairQ foundP foundQ exponent canonical
  omega

end Cryptopals.RSA61SearchLocalCrtPrivateWork
