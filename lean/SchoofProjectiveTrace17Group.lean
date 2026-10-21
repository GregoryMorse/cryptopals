import SchoofProjectiveScale

/-! A reusable certified Jacobian path for
    pi²(P) + [10]P = [13]pi(P). -/
namespace Cryptopals.SchoofProjectiveTrace17Group

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScale
open Cryptopals.QuadraticTwistCount

theorem checked_path_implies_group_trace
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (p image image2 two four eight ten
      firstTwo firstFour firstEight firstFive firstThirteen total : Point K)
    (twoNonzero : (2 : K) ≠ 0)
    (pOnCurve : ∀ _h : p.z ≠ 0,
      (shortCurve a b).Nonsingular (p.x / p.z ^ 2) (p.y / p.z ^ 3))
    (imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3))
    (image2OnCurve : ∀ _h : image2.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image2.x / image2.z ^ 2) (image2.y / image2.z ^ 3))
    (eTwo : two = doubleHost a p)
    (eFour : four = doubleHost a two)
    (eEight : eight = doubleHost a four)
    (eTen : ten = addHost a two eight)
    (eFirstTwo : firstTwo = doubleHost a image)
    (eFirstFour : firstFour = doubleHost a firstTwo)
    (eFirstEight : firstEight = doubleHost a firstFour)
    (eFirstFive : firstFive = addHost a image firstFour)
    (eFirstThirteen : firstThirteen = addHost a firstFive firstEight)
    (eTotal : total = addHost a image2 ten)
    (scan : samePoint total firstThirteen) :
    decode a b image2 image2OnCurve +
      10 • decode a b p pOnCurve =
        13 • decode a b image imageOnCurve := by
  let q : Certified a b := ⟨p, pOnCurve⟩
  let f : Certified a b := ⟨image, imageOnCurve⟩
  let f2 : Certified a b := ⟨image2, image2OnCurve⟩
  let q2 := double twoNonzero q
  let q4 := double twoNonzero q2
  let q8 := double twoNonzero q4
  let q10 := add twoNonzero q2 q8
  let fTwo := double twoNonzero f
  let fFour := double twoNonzero fTwo
  let fEight := double twoNonzero fFour
  let fFive := add twoNonzero f fFour
  let fThirteen := add twoNonzero fFive fEight
  let summed := add twoNonzero f2 q10
  have q2Raw : q2.raw = two := by
    change doubleHost a p = two
    exact eTwo.symm
  have q4Raw : q4.raw = four := by
    change doubleHost a q2.raw = four
    rw [q2Raw]
    exact eFour.symm
  have q8Raw : q8.raw = eight := by
    change doubleHost a q4.raw = eight
    rw [q4Raw]
    exact eEight.symm
  have q10Raw : q10.raw = ten := by
    change addHost a q2.raw q8.raw = ten
    rw [q2Raw, q8Raw]
    exact eTen.symm
  have fTwoRaw : fTwo.raw = firstTwo := by
    change doubleHost a image = firstTwo
    exact eFirstTwo.symm
  have fFourRaw : fFour.raw = firstFour := by
    change doubleHost a fTwo.raw = firstFour
    rw [fTwoRaw]
    exact eFirstFour.symm
  have fEightRaw : fEight.raw = firstEight := by
    change doubleHost a fFour.raw = firstEight
    rw [fFourRaw]
    exact eFirstEight.symm
  have fFiveRaw : fFive.raw = firstFive := by
    change addHost a f.raw fFour.raw = firstFive
    rw [fFourRaw]
    exact eFirstFive.symm
  have fThirteenRaw : fThirteen.raw = firstThirteen := by
    change addHost a fFive.raw fEight.raw = firstThirteen
    rw [fFiveRaw, fEightRaw]
    exact eFirstThirteen.symm
  have summedRaw : summed.raw = total := by
    change addHost a f2.raw q10.raw = total
    rw [q10Raw]
    exact eTotal.symm
  have scanDecoded : decoded summed = decoded fThirteen := by
    apply (samePoint_iff_decode_eq a b summed.raw fThirteen.raw
      summed.onCurve fThirteen.onCurve).mp
    simpa only [summedRaw, fThirteenRaw] using scan
  have dq2 : decoded q2 = 2 • decoded q := by
    rw [show q2 = double twoNonzero q by rfl, decoded_double]
    simp only [two_nsmul]
  have dq4 : decoded q4 = 4 • decoded q := by
    rw [show q4 = double twoNonzero q2 by rfl, decoded_double, dq2]
    simp only [show (4 : ℕ) = 2 + 2 by decide, add_nsmul]
  have dq8 : decoded q8 = 8 • decoded q := by
    rw [show q8 = double twoNonzero q4 by rfl, decoded_double, dq4]
    simp only [show (8 : ℕ) = 4 + 4 by decide, add_nsmul]
  have dq10 : decoded q10 = 10 • decoded q := by
    rw [show q10 = add twoNonzero q2 q8 by rfl, decoded_add, dq2, dq8]
    simp only [show (10 : ℕ) = 2 + 8 by decide, add_nsmul]
  have dfTwo : decoded fTwo = 2 • decoded f := by
    rw [show fTwo = double twoNonzero f by rfl, decoded_double]
    simp only [two_nsmul]
  have dfFour : decoded fFour = 4 • decoded f := by
    rw [show fFour = double twoNonzero fTwo by rfl, decoded_double, dfTwo]
    simp only [show (4 : ℕ) = 2 + 2 by decide, add_nsmul]
  have dfEight : decoded fEight = 8 • decoded f := by
    rw [show fEight = double twoNonzero fFour by rfl, decoded_double, dfFour]
    simp only [show (8 : ℕ) = 4 + 4 by decide, add_nsmul]
  have dfFive : decoded fFive = 5 • decoded f := by
    rw [show fFive = add twoNonzero f fFour by rfl, decoded_add, dfFour]
    simp only [show (5 : ℕ) = 1 + 4 by decide, add_nsmul, one_nsmul]
  have dfThirteen : decoded fThirteen = 13 • decoded f := by
    rw [show fThirteen = add twoNonzero fFive fEight by rfl,
      decoded_add, dfFive, dfEight]
    simp only [show (13 : ℕ) = 5 + 8 by decide, add_nsmul]
  have dSummed : decoded summed = decoded f2 + 10 • decoded q := by
    rw [show summed = add twoNonzero f2 q10 by rfl, decoded_add, dq10]
  simpa only [decoded, q, f, f2] using
    dSummed.symm.trans (scanDecoded.trans dfThirteen)

end Cryptopals.SchoofProjectiveTrace17Group
