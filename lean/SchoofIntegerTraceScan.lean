import SchoofIntegerScalar

/-! The two hosts' exact comparison/scan schedule. Both Z tests are made
before the infinity case; Y is tested only after a passing X comparison;
the scan omits the last unused addition. Split requests propagate as `none`. -/
namespace Cryptopals.SchoofIntegerTraceScan

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.QuadraticTwistCount

def samePoint {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) : Option Bool :=
  (ops.isZero left.z).bind fun leftZero =>
    (ops.isZero right.z).bind fun rightZero =>
      if leftZero then some rightZero
      else if rightZero then some false
      else (ops.isZero (crossX ops right left)).bind fun xEqual =>
        if xEqual then ops.isZero (crossY ops right left) else some false

def matchesFrom {R : Type*} (ops : Arithmetic R) (a : R)
    (target image : SchoofProjective.Point R) :
    Nat → Nat → SchoofProjective.Point R → Option (List Nat)
  | 0, _, _ => some []
  | remaining + 1, index, candidate =>
    (samePoint ops target candidate).bind fun isMatch =>
      let head := if isMatch then [index] else []
      if remaining = 0 then some head
      else (SchoofIntegerProjective.addHost ops a candidate image).bind fun next =>
        (matchesFrom ops a target image remaining (index + 1) next).map
          (fun tail => head ++ tail)

theorem samePoint_meaning {R K : Type*} [Field K] [DecidableEq K]
    (ops : Arithmetic R) (denote : R → K) (laws : Laws ops denote)
    (left right : SchoofProjective.Point R) (result : Bool)
    (returned : samePoint ops left right = some result) :
    SchoofProjective.samePoint (mapPoint denote left) (mapPoint denote right) ↔
      result = true := by
  unfold samePoint at returned
  obtain ⟨leftZero, leftCheck, afterLeft⟩ := Option.bind_eq_some_iff.mp returned
  obtain ⟨rightZero, rightCheck, afterRight⟩ := Option.bind_eq_some_iff.mp afterLeft
  have leftMeaning := laws.isZero left.z leftZero leftCheck
  have rightMeaning := laws.isZero right.z rightZero rightCheck
  cases leftZero with
  | true =>
    have leftFieldZero : denote left.z = 0 := leftMeaning.mpr rfl
    have resultEq : result = rightZero := by simpa using afterRight.symm
    simpa [SchoofProjective.samePoint, mapPoint, leftFieldZero, resultEq]
      using rightMeaning
  | false =>
    have leftFieldNonzero : denote left.z ≠ 0 := by simpa using leftMeaning
    cases rightZero with
    | true =>
      have rightFieldZero : denote right.z = 0 := rightMeaning.mpr rfl
      have resultEq : result = false := by simpa using afterRight.symm
      simp [SchoofProjective.samePoint, mapPoint, leftFieldNonzero,
        rightFieldZero, resultEq]
    | false =>
      have rightFieldNonzero : denote right.z ≠ 0 := by simpa using rightMeaning
      have finite : ¬ ((mapPoint denote left).z = 0 ∨ (mapPoint denote right).z = 0) := by
        simpa only [mapPoint] using not_or_intro leftFieldNonzero rightFieldNonzero
      rw [SchoofProjective.samePoint, ite_eq_right finite]
      have afterFinite : (ops.isZero (crossX ops right left)).bind
          (fun xEqual => if xEqual then ops.isZero (crossY ops right left)
            else some false) = some result := by simpa using afterRight
      obtain ⟨xEqual, xCheck, afterX⟩ := Option.bind_eq_some_iff.mp afterFinite
      have xMeaning := laws.isZero _ xEqual xCheck
      rw [crossX_meaning ops denote laws right left] at xMeaning
      have xComparison :
          (mapPoint denote left).x * (mapPoint denote right).z ^ 2 =
            (mapPoint denote right).x * (mapPoint denote left).z ^ 2 ↔
              xEqual = true := by
        simpa only [SchoofProjective.crossX, sub_eq_zero] using xMeaning
      cases xEqual with
      | false =>
        have xNotEqual := xComparison
        have resultEq : result = false := by simpa using afterX.symm
        simp_all only [Bool.false_eq_true, iff_false, false_and, not_false_eq_true]
      | true =>
        have xMatches := xComparison.mpr rfl
        have yCheck : ops.isZero (crossY ops right left) = some result := by
          simpa using afterX
        have yMeaning := laws.isZero _ result yCheck
        rw [crossY_meaning ops denote laws right left] at yMeaning
        simpa only [SchoofProjective.crossY, sub_eq_zero, xMatches, true_and]
          using yMeaning

theorem matchesFrom_meaning {R K : Type*} [Field K] [DecidableEq K]
    (ops : Arithmetic R) (denote : R → K) (laws : Laws ops denote)
    (a : R) (b : K) [(shortCurve (denote a) b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (target image : SchoofProjective.Point R)
    (certTarget certImage : Certified (denote a) b)
    (targetMeaning : mapPoint denote target = certTarget.raw)
    (imageMeaning : mapPoint denote image = certImage.raw)
    (remaining index : Nat) (candidate : SchoofProjective.Point R)
    (certCandidate : Certified (denote a) b)
    (candidateMeaning : mapPoint denote candidate = certCandidate.raw)
    (result : List Nat)
    (returned : matchesFrom ops a target image remaining index candidate = some result) :
    result = SchoofTraceCRT.incrementalMatchesFrom
      (decoded certTarget) (decoded certImage) remaining index (decoded certCandidate) := by
  induction remaining generalizing index candidate certCandidate result with
  | zero => simpa [matchesFrom, SchoofTraceCRT.incrementalMatchesFrom] using returned.symm
  | succ remaining ih =>
    rw [matchesFrom] at returned
    obtain ⟨isMatch, compared, afterComparison⟩ := Option.bind_eq_some_iff.mp returned
    have compareMeaning : decoded certTarget = decoded certCandidate ↔ isMatch = true := by
      have pointMeaning := samePoint_meaning ops denote laws target candidate isMatch compared
      rw [targetMeaning, candidateMeaning] at pointMeaning
      rw [samePoint_iff_decode_eq (denote a) b certTarget.raw certCandidate.raw
        certTarget.onCurve certCandidate.onCurve] at pointMeaning
      exact pointMeaning
    have headMeaning : (if isMatch then [index] else []) =
        (if decoded certTarget = decoded certCandidate then [index] else []) := by
      cases isMatch <;> simp_all
    by_cases last : remaining = 0
    · subst remaining
      have resultEq : result = if isMatch then [index] else [] := by
        simpa using afterComparison.symm
      simpa only [SchoofTraceCRT.incrementalMatchesFrom, resultEq, headMeaning,
        List.append_nil]
    · rw [ite_eq_right last] at afterComparison
      obtain ⟨next, added, afterAdd⟩ := Option.bind_eq_some_iff.mp afterComparison
      obtain ⟨tail, tailReturned, assembled⟩ := Option.map_eq_some_iff.mp afterAdd
      let certNext := SchoofProjectiveScale.add twoNonzero certCandidate certImage
      have nextMeaning : mapPoint denote next = certNext.raw := by
        rw [addHost_meaning ops denote laws a candidate image next added,
          candidateMeaning, imageMeaning]
        rfl
      have tailMeaning := ih (index + 1) next certNext nextMeaning tail tailReturned
      rw [← assembled, headMeaning, tailMeaning]
      simp only [SchoofTraceCRT.incrementalMatchesFrom, certNext, decoded_add]

end Cryptopals.SchoofIntegerTraceScan
