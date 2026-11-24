import PolynomialEDFTreeCost63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateWork63

open GF128WordEDF GF128WordPolynomial GF128WordFrobenius
open GF128WordTrace GF128WordGCD GF128WordDivision

abbrev Word := GF128Bit.Word

/-- Instrument the existing trace recurrence, counting each square-and-reduce
    step. The output component uses the same transition as `traceLoopWords`. -/
def traceLoopWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → (List Word × List Word) × Nat
  | 0, term, accumulator => ((term, accumulator), 0)
  | steps + 1, term, accumulator =>
      let later := traceLoopWork modulus nonempty steps
        (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      (later.1, later.2 + 1)

theorem traceLoopWork_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    (traceLoopWork modulus nonempty steps term accumulator).1 =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps inductionHypothesis =>
      simpa only [traceLoopWork, traceLoopWords] using
        inductionHypothesis
          (squareModWords modulus term nonempty)
          (trimWords (addWords accumulator term))

theorem traceLoopWork_count (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    (traceLoopWork modulus nonempty steps term accumulator).2 = steps := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps inductionHypothesis =>
      simp only [traceLoopWork]
      rw [inductionHypothesis]

def traceModWork (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) : List Word × Nat :=
  let loop := traceLoopWork modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []
  (loop.1.2, loop.2)

theorem traceModWork_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWork modulus seed nonempty steps).1 =
      traceModWords modulus seed nonempty steps := by
  exact congrArg Prod.snd
    (traceLoopWork_result modulus nonempty steps
      (seedRemainderWords modulus seed nonempty) [])

theorem traceModWork_count (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWork modulus seed nonempty steps).2 = steps :=
  traceLoopWork_count modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []

/-- Instrument the existing bounded Euclidean loop, charging one polynomial
    division on every nonempty-right iteration. -/
def gcdLoopWork : Nat → List Word → List Word → List Word × Nat
  | 0, left, _ => (trimWords left, 0)
  | fuel + 1, left, right =>
      if rightEmpty : trimWords right = [] then (trimWords left, 0)
      else
        let result := divideWords left right rightEmpty
        let later := gcdLoopWork fuel (trimWords right) result.2
        (later.1, later.2 + 1)

theorem gcdLoopWork_result (fuel : Nat) (left right : List Word) :
    (gcdLoopWork fuel left right).1 = gcdLoop fuel left right := by
  induction fuel generalizing left right with
  | zero => rfl
  | succ fuel inductionHypothesis =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWork, gcdLoop, empty]
      · simpa only [gcdLoopWork, gcdLoop, empty, dite_false] using
          inductionHypothesis (trimWords right) (divideWords left right empty).2

theorem gcdLoopWork_count (fuel : Nat) (left right : List Word) :
    (gcdLoopWork fuel left right).2 ≤ fuel := by
  induction fuel generalizing left right with
  | zero => simp [gcdLoopWork]
  | succ fuel inductionHypothesis =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWork, empty]
      · simp only [gcdLoopWork, empty, dite_false]
        have later := inductionHypothesis
          (trimWords right) (divideWords left right empty).2
        omega

def gcdWordsWork (left right : List Word) : List Word × Nat :=
  gcdLoopWork (trimWords right).length left right

theorem gcdWordsWork_result (left right : List Word) :
    (gcdWordsWork left right).1 = gcdWords left right :=
  gcdLoopWork_result _ left right

theorem gcdWordsWork_count (left right : List Word) :
    (gcdWordsWork left right).2 ≤ (trimWords right).length :=
  gcdLoopWork_count _ left right

/-- One seed reduction, one reduction per trace step, and the Euclidean
    divisions after the trace. The monic normalization is outside this count. -/
def candidateWithDivisionCount (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : List Word × Nat :=
  let trace := traceModWork state.value (basisMonomialWords power bit)
    state.nonempty (128 * state.degree)
  let gcd := gcdWordsWork state.value trace.1
  (monicWords gcd.1, 1 + trace.2 + gcd.2)

theorem candidateWithDivisionCount_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithDivisionCount state power bit).1 =
      traceSplitWords state.value state.nonempty state.degree power bit := by
  simp [candidateWithDivisionCount, traceSplitWords, monicGcdWords,
    traceModWork_result, gcdWordsWork_result]

theorem candidateWithDivisionCount_work (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithDivisionCount state power bit).2 ≤
      1 + 128 * state.degree +
        (trimWords (traceModWords state.value (basisMonomialWords power bit)
          state.nonempty (128 * state.degree))).length := by
  have traceCount := traceModWork_count state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceResult := traceModWork_result state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have gcdCount := gcdWordsWork_count state.value
    (traceModWork state.value (basisMonomialWords power bit)
      state.nonempty (128 * state.degree)).1
  simp only [candidateWithDivisionCount]
  rw [traceResult] at gcdCount
  rw [traceCount, traceResult]
  omega

end Cryptopals.PolynomialEDFCandidateWork63
