import PaddingLinearPrefixRecurrence47

set_option autoImplicit false

namespace Cryptopals.PaddingSecondHit47

open PaddingIntervals PaddingSourceScan PaddingSourceSeek
open PaddingSourceSingle PaddingSourceController
open PaddingOracleSourceTrace
open PaddingLinearSelectorFamily47 PaddingLinearPrefixRecurrence47
open PaddingInitialHit47

def firstWidth (b : Int) : Int := (b - 1) / 129

theorem first_width_bounds (b : Int) (largeB : 387 < b) :
    3 ≤ firstWidth b ∧
    129 * firstWidth b ≤ b - 1 ∧
    b ≤ 129 * (firstWidth b + 1) ∧
    2 * b ≤ 384 * firstWidth b ∧
    383 * firstWidth b < 4 * b ∧
    385 * firstWidth b < 254 * b := by
  dsimp [firstWidth]
  omega

theorem next_start_quotient (b : Int) (largeB : 387 < b) :
    ceilDiv (2 * ((2 * b + firstWidth b) * 129 - 2 * b))
      (256 * b) = 3 := by
  obtain ⟨widthAtLeast, _, _, _, _, widthUpper⟩ :=
    first_width_bounds b largeB
  have atMost : ceilDiv
      (2 * ((2 * b + firstWidth b) * 129 - 2 * b))
        (256 * b) ≤ 3 :=
    (ceiling_division _ _ 3 (by omega : 0 < 256 * b)).mpr
    (by dsimp [firstWidth] at widthUpper ⊢; omega)
  have aboveTwo : ¬ ceilDiv
      (2 * ((2 * b + firstWidth b) * 129 - 2 * b))
        (256 * b) ≤ 2 := by
    intro bound
    have impossible := (ceiling_division _ _ 2
      (by omega : 0 < 256 * b)).mp bound
    omega
  omega

theorem next_window (b : Int) (largeB : 387 < b) :
    (window (2 * b, 2 * b + firstWidth b) (256 * b) b 3).first =
      384 ∧
    (window (2 * b, 2 * b + firstWidth b) (256 * b) b 3).last =
      385 := by
  obtain ⟨_, _, _, widthEnough, widthSmall, _⟩ :=
    first_width_bounds b largeB
  constructor
  · change ceilDiv (2 * b + 3 * (256 * b))
      (2 * b + firstWidth b) = 384
    have positive : 0 < 2 * b + firstWidth b := by omega
    have atMost := (ceiling_division _ _ 384 positive).mpr
      (by omega : 2 * b + 3 * (256 * b) ≤
        384 * (2 * b + firstWidth b))
    have above : ¬ ceilDiv (2 * b + 3 * (256 * b))
        (2 * b + firstWidth b) ≤ 383 := by
      intro bound
      have impossible := (ceiling_division _ _ 383 positive).mp bound
      omega
    omega
  · change (3 * b - 1 + 3 * (256 * b)) / (2 * b) = 385
    rw [Int.ediv_eq_iff_of_pos (by omega : 0 < 2 * b)]
    constructor <;> omega

theorem oracle_384_rejected (b : Int) (largeB : 387 < b) :
    honestOracle b 384 = false :=
  rejects_between b 2 384 (by omega) (by omega)
    (by omega) (by omega) (by omega)

theorem oracle_385_accepted (b : Int) (largeB : 387 < b) :
    honestOracle b 385 = true := by
  have product : (2 * b + 1) * 385 =
      (2 * b + 385) + (256 * b) * 3 := by ring
  have residue : ((2 * b + 1) * 385) % (256 * b) = 2 * b + 385 := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold honestOracle
  rw [residue]
  simp [show 2 * b ≤ 2 * b + 385 by omega,
    show 2 * b + 385 < 3 * b by omega]

theorem next_seek (b : Int) (largeB : 387 < b) :
    (seek (2 * b, 2 * b + firstWidth b) (256 * b) b 3
      (3 * b).toNat).answer = some 3 ∧
    (seek (2 * b, 2 * b + firstWidth b) (256 * b) b 3
      (3 * b).toNat).skipped = [] ∧
    (seek (2 * b, 2 * b + firstWidth b) (256 * b) b 3
      (3 * b).toNat).windows = 1 := by
  have bounds := next_window b largeB
  have valid : (window (2 * b, 2 * b + firstWidth b)
      (256 * b) b 3).first ≤
      (window (2 * b, 2 * b + firstWidth b)
        (256 * b) b 3).last := by
    omega
  cases count : (3 * b).toNat with
  | zero => omega
  | succ remainder =>
      simp [seek, valid]

theorem next_scan (b : Int) (fuel : Nat)
    (largeB : 387 < b) (enough : 2 ≤ fuel) :
    (scan (honestOracle b) 384 385 fuel).answer = some 385 ∧
    (scan (honestOracle b) 384 385 fuel).calls = 2 := by
  have fuelEq : fuel = (fuel - 2) + 2 := by omega
  rw [fuelEq]
  simp [scan, oracle_384_rejected b largeB,
    oracle_385_accepted b largeB]

theorem next_search (b : Int) (fuel : Nat)
    (largeB : 387 < b) (enough : 2 ≤ fuel) :
    (PaddingSourceSingle.search (honestOracle b)
      (2 * b, 2 * b + firstWidth b) (256 * b) b 3 fuel).answer =
        some 385 ∧
    (PaddingSourceSingle.search (honestOracle b)
      (2 * b, 2 * b + firstWidth b) (256 * b) b 3 fuel).calls = 2 := by
  cases fuel with
  | zero => omega
  | succ budget =>
      have located := (next_seek b largeB).1
      have windowBounds := next_window b largeB
      have scanned := next_scan b (budget + 1) largeB (by omega)
      rw [PaddingSourceSingle.search]
      dsimp only
      rw [located]
      dsimp only
      rw [windowBounds.1, windowBounds.2]
      rw [scanned.1]
      simp [scanned.2]

theorem next_choose (b : Int) (state : State) (fuel : Nat)
    (largeB : 387 < b) (enough : 2 ≤ fuel)
    (previous : state.previous = some 129)
    (intervals : state.intervals =
      [(2 * b, 2 * b + firstWidth b)]) :
    (choose (honestOracle b) (256 * b) b state fuel).answer =
      some 385 ∧
    (choose (honestOracle b) (256 * b) b state fuel).calls = 2 := by
  have quotient := next_start_quotient b largeB
  simpa only [choose, previous, intervals, quotient] using
    next_search b fuel largeB enough

theorem second_refine_exact_list (b : Int) (largeB : 387 < b) :
    PaddingOracleHostMerge.refine
      [(2 * b, 2 * b + firstWidth b)] 385 (256 * b) b =
        [(2 * b, 2 * b + (b - 1) / 385)] := by
  obtain ⟨widthPositive, _, _, _, _, narrow⟩ :=
    first_width_bounds b largeB
  have refined := anchored_refine_exact_list b (firstWidth b) 3 385
    (by omega) (by omega) (by omega) (by omega)
    (by omega) (by simpa only [mul_comm] using narrow)
  have smaller : (b - 1) / 385 ≤ firstWidth b := by
    dsimp [firstWidth]
    omega
  simpa only [min_eq_right smaller] using refined

theorem second_width_halves (b : Int) (largeB : 387 < b) :
    2 * ((b - 1) / 385) ≤ firstWidth b := by
  obtain ⟨_, _, _, widthEnough, _, _⟩ :=
    first_width_bounds b largeB
  have halves := anchored_width_halves b (firstWidth b) 385
    (by omega) (by omega) (by omega)
  have smaller : (b - 1) / 385 ≤ firstWidth b := by
    dsimp [firstWidth]
    omega
  simpa only [min_eq_right smaller] using halves

def afterFirstChoice (b : Int) (initial : State) (fuel : Nat) : State :=
  nextState initial (selectedStep (256 * b) b initial
    (choose (honestOracle b) (256 * b) b initial fuel) 129)

theorem first_two_selected_choices (b : Int) (initial : State)
    (fuel : Nat) (largeB : 387 < b) (enough : 46 ≤ fuel)
    (initialPrevious : initial.previous = none)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)]) :
    (choose (honestOracle b) (256 * b) b initial fuel).answer =
        some 129 ∧
    (choose (honestOracle b) (256 * b) b initial fuel).calls = 44 ∧
    (afterFirstChoice b initial fuel).intervals =
      [(2 * b, 2 * b + firstWidth b)] ∧
    (choose (honestOracle b) (256 * b) b
      (afterFirstChoice b initial fuel) (fuel - 44)).answer =
        some 385 ∧
    (choose (honestOracle b) (256 * b) b
      (afterFirstChoice b initial fuel) (fuel - 44)).calls = 2 := by
  have first := initial_choose_hit b initial fuel largeB (by omega)
    initialPrevious
  have nextIntervals : (afterFirstChoice b initial fuel).intervals =
      [(2 * b, 2 * b + firstWidth b)] := by
    simp only [afterFirstChoice, nextState, selectedStep]
    rw [initialIntervals, first_refine_exact_list b largeB]
    rfl
  have nextPrevious : (afterFirstChoice b initial fuel).previous =
      some 129 := rfl
  have second := next_choose b (afterFirstChoice b initial fuel)
    (fuel - 44) largeB (by omega) nextPrevious nextIntervals
  exact ⟨first.1, first.2, nextIntervals, second.1, second.2⟩

end Cryptopals.PaddingSecondHit47
