import SchoofPairProjective

/-! The hosts' incremental candidate scan in the polynomial-pair model.
The final iteration performs its comparison without an unused addition.
Only reached comparison/addition branches require zero-or-unit evidence. -/
namespace Cryptopals.SchoofPairProjectiveIncremental

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPairProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScale

variable {K : Type*} [Field K] [DecidableEq K]

noncomputable def matchesFrom (psi f : K[X]) (a : K)
    (target image : RawPoint (K := K)) :
    Nat → Nat → RawPoint (K := K) → List Nat
  | 0, _, _ => []
  | remaining + 1, index, candidate => by
      classical
      exact (if qsamePointSource psi f target candidate then [index] else []) ++
        (if remaining = 0 then [] else
          matchesFrom psi f a target image remaining (index + 1)
            (qaddHost psi f a candidate image))

noncomputable def Visited (psi f : K[X]) (a : K)
    (target image : RawPoint (K := K)) :
    Nat → RawPoint (K := K) → Prop
  | 0, _ => True
  | remaining + 1, candidate =>
      VisitedSameSource psi f target candidate ∧
        (if remaining = 0 then True else
          VisitedAdd psi f candidate image ∧
            Visited psi f a target image remaining
              (qaddHost psi f a candidate image))

theorem matchesFrom_refines_group (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curve : y * y = f.eval x)
    (target image : RawPoint (K := K))
    (certifiedTarget certifiedImage : Certified a b)
    (targetMeaning : fieldSpecialize x y target = certifiedTarget.raw)
    (imageMeaning : fieldSpecialize x y image = certifiedImage.raw)
    (remaining index : Nat) (candidate : RawPoint (K := K))
    (certifiedCandidate : Certified a b)
    (candidateMeaning : fieldSpecialize x y candidate = certifiedCandidate.raw)
    (visited : Visited psi f a target image remaining candidate) :
    matchesFrom psi f a target image remaining index candidate =
      Cryptopals.SchoofTraceCRT.incrementalMatchesFrom
        (decoded certifiedTarget) (decoded certifiedImage)
        remaining index (decoded certifiedCandidate) := by
  classical
  induction remaining generalizing index candidate certifiedCandidate with
  | zero => rfl
  | succ remaining ih =>
      have compareMeaning : qsamePointSource psi f target candidate ↔
          decoded certifiedTarget = decoded certifiedCandidate := by
        rw [qsamePointSource_iff_fieldSpecialize psi f x y root curve
          target candidate visited.1, targetMeaning, candidateMeaning]
        exact samePoint_iff_decode_eq a b certifiedTarget.raw
          certifiedCandidate.raw certifiedTarget.onCurve certifiedCandidate.onCurve
      by_cases last : remaining = 0
      · subst remaining
        simp [matchesFrom, Cryptopals.SchoofTraceCRT.incrementalMatchesFrom,
          compareMeaning]
      · have tail := (ite_eq_right last).mp visited.2
        let next := add twoNonzero certifiedCandidate certifiedImage
        have nextMeaning : fieldSpecialize x y (qaddHost psi f a candidate image) =
            next.raw := by
          rw [fieldSpecialize_qaddHost_visited psi f a x y root curve
            candidate image tail.1, candidateMeaning, imageMeaning]
          rfl
        have nextStep := ih (index + 1) (qaddHost psi f a candidate image)
          next nextMeaning tail.2
        simp only [matchesFrom, ite_eq_right last,
          Cryptopals.SchoofTraceCRT.incrementalMatchesFrom,
          compareMeaning, nextStep, next, decoded_add]

noncomputable def traceScan (psi f : K[X]) (a : K)
    (ell characteristic : Nat)
    (point image twice : RawPoint (K := K)) : List Nat :=
  matchesFrom psi f a (qtraceTarget psi f a characteristic ell point twice)
    image ell 0 qinfinity

theorem traceScan_singleton_of_visited (psi f : K[X]) (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0) (curve : y * y = f.eval x)
    (ell characteristic actual : Nat)
    (point image twice : RawPoint (K := K))
    (certifiedPoint certifiedImage certifiedTwice : Certified a b)
    (pointMeaning : fieldSpecialize x y point = certifiedPoint.raw)
    (imageMeaning : fieldSpecialize x y image = certifiedImage.raw)
    (twiceMeaning : fieldSpecialize x y twice = certifiedTwice.raw)
    (pointOrder : addOrderOf (decoded certifiedPoint) = ell)
    (imageOrder : addOrderOf (decoded certifiedImage) = ell)
    (actualBound : actual < ell)
    (traceEquation : decoded certifiedTwice + characteristic • decoded certifiedPoint =
      actual • decoded certifiedImage)
    (visitedPoint : VisitedRun psi f a (characteristic % ell) qinfinity point)
    (visitedTarget : VisitedAdd psi f twice
      (qscalePoint psi f a (characteristic % ell) point))
    (visitedCandidates : Visited psi f a
      (qtraceTarget psi f a characteristic ell point twice) image ell qinfinity) :
    traceScan psi f a ell characteristic point image twice = [actual] := by
  classical
  let certifiedTarget := add twoNonzero certifiedTwice
    (scale twoNonzero (characteristic % ell) certifiedPoint)
  have scaledMeaning := fieldSpecialize_qscalePoint_visited_eq_certified_raw
    psi f a b x y twoNonzero root curve (characteristic % ell)
    point certifiedPoint pointMeaning visitedPoint
  have targetMeaning : fieldSpecialize x y
      (qtraceTarget psi f a characteristic ell point twice) = certifiedTarget.raw := by
    unfold qtraceTarget certifiedTarget
    rw [fieldSpecialize_qaddHost_visited psi f a x y root curve
      twice _ visitedTarget, twiceMeaning, scaledMeaning]
    rfl
  have zeroMeaning : fieldSpecialize x y (qinfinity (K := K)) = (zero a b).raw := by
    rw [fieldSpecialize_qinfinity]
    rfl
  have refined := matchesFrom_refines_group psi f a b x y twoNonzero root curve
    (qtraceTarget psi f a characteristic ell point twice) image
    certifiedTarget certifiedImage targetMeaning imageMeaning ell 0 qinfinity
    (zero a b) zeroMeaning visitedCandidates
  change matchesFrom psi f a _ image ell 0 qinfinity = _
  rw [refined, decoded_zero,
    Cryptopals.SchoofTraceCRT.incrementalMatches_eq_matchingTraces]
  have scalar : (characteristic % ell) • decoded certifiedPoint =
      characteristic • decoded certifiedPoint := by
    simpa only [pointOrder] using mod_addOrderOf_nsmul
      (decoded certifiedPoint) characteristic
  have equation : decoded certifiedTarget = actual • decoded certifiedImage := by
    rw [show certifiedTarget = add twoNonzero certifiedTwice
      (scale twoNonzero (characteristic % ell) certifiedPoint) by rfl,
      decoded_add, decoded_scale, scalar]
    exact traceEquation
  have singleton := Cryptopals.SchoofTraceCRT.matching_group_traces_singleton
    ell characteristic actual (decoded certifiedPoint) (decoded certifiedImage)
    (decoded certifiedTwice) imageOrder actualBound traceEquation
  convert singleton using 1
  rw [equation, traceEquation]

end Cryptopals.SchoofPairProjectiveIncremental
