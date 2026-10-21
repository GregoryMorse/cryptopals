import GF128WordTrace

/-! The finite equal-degree trace-split scan and its recursive branch contract. -/
namespace Cryptopals.GF128WordEDF

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD
open GF128WordTrace

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

/-- Python/C# scan powers `1, ..., size-1`, each with bits `127, ..., 0`. -/
def scanOrder (size : Nat) : List (Nat × Fin 128) :=
  ((List.range size).filter (0 < ·)).flatMap fun power =>
    (List.finRange 128).reverse.map fun bit => (power, bit)

theorem scanOrder_contains (size power : Nat) (bit : Fin 128)
    (positive : 0 < power) (inBounds : power < size) :
    (power, bit) ∈ scanOrder size := by
  simp only [scanOrder, List.mem_flatMap]
  refine ⟨power, ?_, ?_⟩
  · simp [positive, inBounds]
  · simp

def traceSplitWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ [])
    (degree power : Nat) (bit : Fin 128) : List Word :=
  monicGcdWords modulus
    (traceModWords modulus (basisMonomialWords power bit)
      modulusNonempty (128 * degree))

def ProperTraceSplit (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ [])
    (degree power : Nat) (bit : Fin 128) : Prop :=
  0 < (denote (traceSplitWords modulus modulusNonempty degree power bit)).natDegree ∧
    (denote (traceSplitWords modulus modulusNonempty degree power bit)).natDegree <
      (denote modulus).natDegree

/-- The host's list-length success test is exactly the mathematical
    positive/proper-degree condition for the canonical monic gcd. -/
theorem properTraceSplit_length_iff (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ [])
    (degree power : Nat) (bit : Fin 128) :
    (1 < (traceSplitWords modulus modulusNonempty degree power bit).length ∧
      (traceSplitWords modulus modulusNonempty degree power bit).length <
        (trimWords modulus).length) ↔
      ProperTraceSplit modulus modulusNonempty degree power bit := by
  let split := traceSplitWords modulus modulusNonempty degree power bit
  change (1 < split.length ∧ split.length < (trimWords modulus).length) ↔
    0 < (denote split).natDegree ∧
      (denote split).natDegree < (denote modulus).natDegree
  have canonical : trimWords split = split :=
    monicGcdWords_canonical modulus
      (traceModWords modulus (basisMonomialWords power bit)
        modulusNonempty (128 * degree))
  by_cases empty : split = []
  · simp [empty, denote]
  · have splitNonempty : trimWords split ≠ [] := by
      rw [canonical]
      exact empty
    have splitLength : split.length = (denote split).natDegree + 1 := by
      have result := canonical_length_eq_degree_add_one split splitNonempty
      simpa only [canonical, denote_trimWords] using result
    have modulusLength : (trimWords modulus).length =
        (denote modulus).natDegree + 1 := by
      have result := canonical_length_eq_degree_add_one modulus modulusNonempty
      simpa only [denote_trimWords] using result
    rw [splitLength, modulusLength]
    omega

/-- The executable first-match scan uses only canonical coefficient-list
    lengths, exactly as the Python and C# implementations do. -/
def firstProperTraceSplit (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) : Option (Nat × Fin 128) :=
  (scanOrder ((trimWords modulus).length - 1)).find? fun pair =>
    decide (1 < (traceSplitWords modulus modulusNonempty degree pair.1 pair.2).length ∧
      (traceSplitWords modulus modulusNonempty degree pair.1 pair.2).length <
        (trimWords modulus).length)

theorem firstProperTraceSplit_sound (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat)
    (power : Nat) (bit : Fin 128)
    (found : firstProperTraceSplit modulus modulusNonempty degree =
      some (power, bit)) :
    (power, bit) ∈ scanOrder ((trimWords modulus).length - 1) ∧
      ProperTraceSplit modulus modulusNonempty degree power bit := by
  classical
  unfold firstProperTraceSplit at found
  have membership := List.mem_of_find?_eq_some found
  have property := List.find?_some found
  exact ⟨membership,
    (properTraceSplit_length_iff modulus modulusNonempty degree power bit).mp
      (by simpa only [decide_eq_true_eq] using property)⟩

/-- When a same-degree bucket has two distinct irreducible components, the
    finite high-bit-to-low-bit trace scan finds a proper word-list gcd. -/
theorem firstProperTraceSplit_complete
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ power : Nat, ∃ bit : Fin 128,
      firstProperTraceSplit modulus modulusNonempty left.natDegree =
        some (power, bit) ∧
      ProperTraceSplit modulus modulusNonempty left.natDegree power bit := by
  classical
  obtain ⟨power, positive, inDegree, bit, proper⟩ :=
    scanned_trace_loop_has_proper_gcd modulus modulusNonempty
      left right leftIrreducible rightIrreducible rightNotDividesLeft
      leftDivides rightDivides sameDegree
  have sizeEq : (trimWords modulus).length - 1 =
      (denote modulus).natDegree := by
    rw [canonical_length_eq_degree_add_one modulus modulusNonempty,
      denote_trimWords]
    omega
  have inScan : (power, bit) ∈
      scanOrder ((trimWords modulus).length - 1) := by
    rw [sizeEq]
    exact scanOrder_contains _ power bit positive inDegree
  have properCondition :=
    (properTraceSplit_length_iff modulus modulusNonempty left.natDegree power bit).mpr
      proper
  have existsValid :
      ((scanOrder ((trimWords modulus).length - 1)).find?
        (fun pair => decide (1 <
          (traceSplitWords modulus modulusNonempty left.natDegree pair.1 pair.2).length ∧
          (traceSplitWords modulus modulusNonempty left.natDegree pair.1 pair.2).length <
            (trimWords modulus).length))).isSome := by
    apply List.find?_isSome.mpr
    exact ⟨(power, bit), inScan, by
      simpa only [decide_eq_true_eq] using properCondition⟩
  unfold firstProperTraceSplit
  cases result : (scanOrder ((trimWords modulus).length - 1)).find?
      (fun pair => decide (1 <
        (traceSplitWords modulus modulusNonempty left.natDegree pair.1 pair.2).length ∧
        (traceSplitWords modulus modulusNonempty left.natDegree pair.1 pair.2).length <
          (trimWords modulus).length)) with
  | none =>
      rw [result] at existsValid
      cases existsValid
  | some pair =>
      rcases pair with ⟨foundPower, foundBit⟩
      refine ⟨foundPower, foundBit, rfl, ?_⟩
      apply (properTraceSplit_length_iff modulus modulusNonempty
        left.natDegree foundPower foundBit).mp
      simpa only [decide_eq_true_eq] using List.find?_some result

/-- A successful word-list trace split feeds two strictly smaller exact
    division branches. The quotient is the executable long-division result. -/
theorem properTraceSplit_exact_branches
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit modulus modulusNonempty degree power bit) :
    let split := traceSplitWords modulus modulusNonempty degree power bit
    ∃ splitNonempty : trimWords split ≠ [],
      ∃ quotient : List Word,
        (divideWords modulus split splitNonempty).1 = quotient ∧
        (divideWords modulus split splitNonempty).2 = [] ∧
        denote split * denote quotient = denote modulus ∧
        0 < (denote split).natDegree ∧
        (denote split).natDegree < (denote modulus).natDegree ∧
        0 < (denote quotient).natDegree ∧
        (denote quotient).natDegree < (denote modulus).natDegree := by
  let split := traceSplitWords modulus modulusNonempty degree power bit
  have positive : 0 < (denote split).natDegree := proper.1
  have strict : (denote split).natDegree < (denote modulus).natDegree := proper.2
  have splitNonzero : denote split ≠ 0 := by
    intro zero
    simp [zero] at positive
  have splitNonempty : trimWords split ≠ [] :=
    trimWords_nonempty_of_denote_nonzero split splitNonzero
  have splitDivides : denote split ∣ denote modulus :=
    (monicGcdWords_universal modulus
      (traceModWords modulus (basisMonomialWords power bit)
        modulusNonempty (128 * degree))).1
  let quotient := (divideWords modulus split splitNonempty).1
  have exact := divideWords_exact_of_dvd modulus split splitNonempty splitDivides
  have modulusNonzero : denote modulus ≠ 0 :=
    denote_nonzero_of_trim_nonempty modulus modulusNonempty
  have quotientNonzero : denote quotient ≠ 0 := by
    intro zero
    exact modulusNonzero (by rw [← exact.2, zero, mul_zero])
  have degreeSum : (denote modulus).natDegree =
      (denote split).natDegree + (denote quotient).natDegree := by
    rw [← exact.2]
    exact Polynomial.natDegree_mul splitNonzero quotientNonzero
  have quotientPositive : 0 < (denote quotient).natDegree := by omega
  have quotientStrict :
      (denote quotient).natDegree < (denote modulus).natDegree := by omega
  exact ⟨splitNonempty, quotient, rfl, exact.1, exact.2,
    positive, strict, quotientPositive, quotientStrict⟩

/-- The invariant passed from a certified distinct-degree bucket to EDF. -/
structure EDFBucket where
  value : List Word
  degree : Nat
  nonempty : trimWords value ≠ []
  canonical : trimWords value = value
  monic : (denote value).Monic
  squarefree : Squarefree (denote value)
  degreePositive : 0 < degree
  positiveDegree : 0 < (denote value).natDegree
  irreducibleDegree : ∀ factor : Polynomial Field,
    Irreducible factor → factor ∣ denote value → factor.natDegree = degree

structure TraceChildren (state : EDFBucket) (power : Nat) (bit : Fin 128) where
  left : EDFBucket
  right : EDFBucket
  first : left.value =
    traceSplitWords state.value state.nonempty state.degree power bit
  product : denote left.value * denote right.value = denote state.value
  leftStrict : (denote left.value).natDegree < (denote state.value).natDegree
  rightStrict : (denote right.value).natDegree < (denote state.value).natDegree

def fromDDFBucket (state : GF128WordFrobenius.DDFState)
    (positiveDegree : 0 < (denote (GF128WordFrobenius.ddfBucket state)).natDegree) :
    EDFBucket :=
  { value := GF128WordFrobenius.ddfBucket state
    degree := state.degree
    nonempty := GF128WordGCD.monicGcdWords_trim_nonempty_of_left state.current
      (GF128WordFrobenius.frobeniusDifferenceWords state.current
        state.currentNonempty state.degree) state.currentNonempty
    canonical := GF128WordGCD.monicGcdWords_canonical state.current
      (GF128WordFrobenius.frobeniusDifferenceWords state.current
        state.currentNonempty state.degree)
    monic := GF128WordFrobenius.ddfBucket_monic state
    squarefree := GF128WordFrobenius.ddfBucket_squarefree state
    degreePositive := state.degreePositive
    positiveDegree := positiveDegree
    irreducibleDegree := GF128WordFrobenius.ddfBucket_irreducible_degree state }

/-- An exact proper trace split preserves every EDF bucket invariant and
    strictly decreases both child degrees, so recursion may use the parent
    polynomial degree as a well-founded measure. -/
def EDFBucket.constructTraceChildren (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    TraceChildren state power bit := by
  let split := traceSplitWords state.value state.nonempty state.degree power bit
  have positive : 0 < (denote split).natDegree := proper.1
  have strict : (denote split).natDegree < (denote state.value).natDegree := proper.2
  have splitNonzero : denote split ≠ 0 := by
    intro zero
    simp [zero] at positive
  have splitNonempty : trimWords split ≠ [] :=
    trimWords_nonempty_of_denote_nonzero split splitNonzero
  have splitDivides : denote split ∣ denote state.value :=
    (monicGcdWords_universal state.value
      (traceModWords state.value (basisMonomialWords power bit)
        state.nonempty (128 * state.degree))).1
  let quotient := (divideWords state.value split splitNonempty).1
  have exact := divideWords_exact_of_dvd state.value split
    splitNonempty splitDivides
  have stateNonzero : denote state.value ≠ 0 :=
    denote_nonzero_of_trim_nonempty state.value state.nonempty
  have quotientNonzero : denote quotient ≠ 0 := by
    intro zero
    exact stateNonzero (by rw [← exact.2, zero, mul_zero])
  have quotientNonempty : trimWords quotient ≠ [] :=
    trimWords_nonempty_of_denote_nonzero quotient quotientNonzero
  have splitNotEmpty : split ≠ [] := by
    intro empty
    exact splitNonempty (by rw [empty]; rfl)
  have splitMonic : (denote split).Monic :=
    monicGcdWords_is_monic state.value
      (traceModWords state.value (basisMonomialWords power bit)
        state.nonempty (128 * state.degree)) splitNotEmpty
  have quotientMonic : (denote quotient).Monic :=
    divideWords_monic_of_dvd state.value split splitNonempty
      splitDivides splitMonic state.monic
  have quotientDivides : denote quotient ∣ denote state.value := by
    refine ⟨denote split, ?_⟩
    simpa only [mul_comm] using exact.2.symm
  have degreeSum : (denote state.value).natDegree =
      (denote split).natDegree + (denote quotient).natDegree := by
    rw [← exact.2]
    exact Polynomial.natDegree_mul splitNonzero quotientNonzero
  have quotientStrict :
      (denote quotient).natDegree < (denote state.value).natDegree := by omega
  have quotientPositive : 0 < (denote quotient).natDegree := by omega
  let left : EDFBucket :=
    { value := split
      degree := state.degree
      nonempty := splitNonempty
      canonical := monicGcdWords_canonical state.value
        (traceModWords state.value (basisMonomialWords power bit)
          state.nonempty (128 * state.degree))
      monic := splitMonic
      squarefree := state.squarefree.squarefree_of_dvd splitDivides
      degreePositive := state.degreePositive
      positiveDegree := positive
      irreducibleDegree := by
        intro factor irreducible divides
        exact state.irreducibleDegree factor irreducible
          (divides.trans splitDivides) }
  let right : EDFBucket :=
    { value := quotient
      degree := state.degree
      nonempty := quotientNonempty
      canonical := (divideWords_canonical state.value split splitNonempty).1
      monic := quotientMonic
      squarefree := state.squarefree.squarefree_of_dvd quotientDivides
      degreePositive := state.degreePositive
      positiveDegree := quotientPositive
      irreducibleDegree := by
        intro factor irreducible divides
        exact state.irreducibleDegree factor irreducible
          (divides.trans quotientDivides) }
  exact { left := left
          right := right
          first := rfl
          product := exact.2
          leftStrict := strict
          rightStrict := quotientStrict }

theorem EDFBucket.certifiedTraceSplit (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    ∃ left right : EDFBucket,
      left.value = traceSplitWords state.value state.nonempty state.degree power bit ∧
      denote left.value * denote right.value = denote state.value ∧
      (denote left.value).natDegree < (denote state.value).natDegree ∧
      (denote right.value).natDegree < (denote state.value).natDegree := by
  let children := state.constructTraceChildren power bit proper
  exact ⟨children.left, children.right, children.first, children.product,
    children.leftStrict, children.rightStrict⟩

/-- A homogeneous EDF bucket whose total degree equals its irreducible
    component degree is itself irreducible, giving the recursion base case. -/
theorem EDFBucket.irreducible_of_degree_eq (state : EDFBucket)
    (degreeEq : (denote state.value).natDegree = state.degree) :
    Irreducible (denote state.value) := by
  have positive : 0 < (denote state.value).natDegree := by
    rw [degreeEq]
    exact state.degreePositive
  have nonzero : denote state.value ≠ 0 := state.monic.ne_zero
  have nonunit : ¬ IsUnit (denote state.value) :=
    Polynomial.not_isUnit_of_natDegree_pos _ positive
  apply (Polynomial.irreducible_iff_lt_natDegree_lt nonzero nonunit).2
  intro divisor divisorMonic degreeRange divides
  have divisorPositive : 0 < divisor.natDegree :=
    (Finset.mem_Ioc.mp degreeRange).1
  have divisorNonunit : ¬ IsUnit divisor :=
    Polynomial.not_isUnit_of_natDegree_pos divisor divisorPositive
  obtain ⟨factor, factorIrreducible, factorDivides⟩ :=
    WfDvdMonoid.exists_irreducible_factor divisorNonunit divisorMonic.ne_zero
  have factorDegree : factor.natDegree = state.degree :=
    state.irreducibleDegree factor factorIrreducible
      (factorDivides.trans divides)
  have bound := Polynomial.natDegree_le_of_dvd factorDivides
    divisorMonic.ne_zero
  have divisorBound : divisor.natDegree ≤
      (denote state.value).natDegree / 2 :=
    (Finset.mem_Ioc.mp degreeRange).2
  omega

/-- Reducibility of a positive-degree square-free bucket yields two
    distinct irreducible divisors, both of the bucket's recorded degree. -/
theorem EDFBucket.two_distinct_irreducible_factors (state : EDFBucket)
    (reducible : ¬ Irreducible (denote state.value)) :
    ∃ left right : Polynomial Field,
      Irreducible left ∧ Irreducible right ∧
      left ∣ denote state.value ∧ right ∣ denote state.value ∧
      ¬ right ∣ left ∧ left.natDegree = right.natDegree := by
  have nonunit : ¬ IsUnit (denote state.value) :=
    Polynomial.not_isUnit_of_natDegree_pos _ state.positiveDegree
  obtain ⟨leftPart, rightPart, leftNonunit, rightNonunit, product⟩ :=
    (irreducible_or_factor nonunit).resolve_left reducible
  have valueNonzero : denote state.value ≠ 0 := state.monic.ne_zero
  have leftNonzero : leftPart ≠ 0 := by
    intro zero
    exact valueNonzero (by rw [product, zero, zero_mul])
  have rightNonzero : rightPart ≠ 0 := by
    intro zero
    exact valueNonzero (by rw [product, zero, mul_zero])
  obtain ⟨left, leftIrreducible, leftDividesPart⟩ :=
    WfDvdMonoid.exists_irreducible_factor leftNonunit leftNonzero
  obtain ⟨right, rightIrreducible, rightDividesPart⟩ :=
    WfDvdMonoid.exists_irreducible_factor rightNonunit rightNonzero
  have leftDivides : left ∣ denote state.value := by
    rw [product]
    exact leftDividesPart.trans (dvd_mul_right _ _)
  have rightDivides : right ∣ denote state.value := by
    rw [product]
    exact rightDividesPart.trans (dvd_mul_left _ _)
  have relativelyPrime : IsRelPrime leftPart rightPart :=
    (squarefree_mul_iff.mp (by rw [← product]; exact state.squarefree)).1
  have distinct : ¬ right ∣ left := by
    intro rightDividesLeft
    have rightDividesBoth : right ∣ leftPart :=
      rightDividesLeft.trans leftDividesPart
    exact rightIrreducible.not_isUnit
      (relativelyPrime rightDividesBoth rightDividesPart)
  exact ⟨left, right, leftIrreducible, rightIrreducible,
    leftDivides, rightDivides, distinct,
    (state.irreducibleDegree left leftIrreducible leftDivides).trans
      (state.irreducibleDegree right rightIrreducible rightDivides).symm⟩

theorem EDFBucket.firstProperTraceSplit_complete (state : EDFBucket)
    (reducible : ¬ Irreducible (denote state.value)) :
    ∃ power : Nat, ∃ bit : Fin 128,
      firstProperTraceSplit state.value state.nonempty state.degree =
        some (power, bit) ∧
      ProperTraceSplit state.value state.nonempty state.degree power bit := by
  obtain ⟨left, right, leftIrreducible, rightIrreducible,
    leftDivides, rightDivides, distinct, sameDegree⟩ :=
    state.two_distinct_irreducible_factors reducible
  have leftDegree := state.irreducibleDegree left leftIrreducible leftDivides
  simpa only [leftDegree] using Cryptopals.GF128WordEDF.firstProperTraceSplit_complete
    state.value state.nonempty left right leftIrreducible rightIrreducible
    distinct leftDivides rightDivides sameDegree

theorem EDFBucket.irreducible_of_scan_exhausted (state : EDFBucket)
    (exhausted : firstProperTraceSplit state.value state.nonempty
      state.degree = none) :
    Irreducible (denote state.value) := by
  by_contra reducible
  obtain ⟨power, bit, found, _⟩ :=
    state.firstProperTraceSplit_complete reducible
  rw [exhausted] at found
  contradiction

def ValidTraceChildren (state : EDFBucket)
    (power : Nat) (bit : Fin 128) (children : EDFBucket × EDFBucket) : Prop :=
  children.1.value = traceSplitWords state.value state.nonempty state.degree power bit ∧
  denote children.1.value * denote children.2.value = denote state.value ∧
  (denote children.1.value).natDegree < (denote state.value).natDegree ∧
  (denote children.2.value).natDegree < (denote state.value).natDegree

theorem EDFBucket.exists_validTraceChildren (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    ∃ children : EDFBucket × EDFBucket,
      ValidTraceChildren state power bit children := by
  obtain ⟨left, right, first, product, leftStrict, rightStrict⟩ :=
    state.certifiedTraceSplit power bit proper
  exact ⟨(left, right), first, product, leftStrict, rightStrict⟩

def EDFBucket.traceChildren (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    EDFBucket × EDFBucket :=
  let children := state.constructTraceChildren power bit proper
  (children.left, children.right)

theorem EDFBucket.traceChildren_spec (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (proper : ProperTraceSplit state.value state.nonempty state.degree power bit) :
    ValidTraceChildren state power bit
      (state.traceChildren power bit proper) :=
  let children := state.constructTraceChildren power bit proper
  ⟨children.first, children.product, children.leftStrict, children.rightStrict⟩

/-- A total degree-bounded model of the deterministic trace fallback. A
    nonirreducible bucket cannot exhaust its scan; each successful split
    consumes one unit of the parent degree budget for both branches. -/
def edfRun : Nat → EDFBucket → List EDFBucket
  | 0, state => [state]
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => [state]
      | some (power, bit) =>
          let proper :=
            (firstProperTraceSplit_sound state.value state.nonempty state.degree
              power bit found).2
          let children := state.traceChildren power bit proper
          edfRun fuel children.1 ++ edfRun fuel children.2

noncomputable def bucketProduct : List EDFBucket → Polynomial Field
  | [] => 1
  | bucket :: rest => denote bucket.value * bucketProduct rest

theorem bucketProduct_append (left right : List EDFBucket) :
    bucketProduct (left ++ right) =
      bucketProduct left * bucketProduct right := by
  induction left with
  | nil => simp [bucketProduct]
  | cons bucket rest inductionHypothesis =>
      simp only [List.cons_append, bucketProduct, inductionHypothesis]
      ring

/-- With fuel at least the parent degree, every leaf of the finite recursive
    trace splitter is irreducible and the leaf product reconstructs the input. -/
theorem edfRun_correct (fuel : Nat) (state : EDFBucket)
    (enoughFuel : (denote state.value).natDegree ≤ fuel) :
    bucketProduct (edfRun fuel state) = denote state.value ∧
      ∀ bucket ∈ edfRun fuel state, Irreducible (denote bucket.value) := by
  induction fuel generalizing state with
  | zero =>
      exact False.elim (by have := state.positiveDegree; omega)
  | succ fuel inductionHypothesis =>
      unfold edfRun
      split
      · rename_i exhausted
        constructor
        · simp [bucketProduct]
        · intro bucket membership
          have same : bucket = state := by simpa using membership
          subst bucket
          exact state.irreducible_of_scan_exhausted exhausted
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        have valid : ValidTraceChildren state power bit children :=
          state.traceChildren_spec power bit proper
        have leftFuel : (denote children.1.value).natDegree ≤ fuel := by
          have strict := valid.2.2.1
          omega
        have rightFuel : (denote children.2.value).natDegree ≤ fuel := by
          have strict := valid.2.2.2
          omega
        obtain ⟨leftProduct, leftIrreducible⟩ :=
          inductionHypothesis children.1 leftFuel
        obtain ⟨rightProduct, rightIrreducible⟩ :=
          inductionHypothesis children.2 rightFuel
        constructor
        · rw [bucketProduct_append, leftProduct, rightProduct]
          exact valid.2.1
        · intro bucket membership
          rcases List.mem_append.mp membership with inLeft | inRight
          · exact leftIrreducible bucket inLeft
          · exact rightIrreducible bucket inRight

theorem edfRun_total_certificate (state : EDFBucket) :
    bucketProduct (edfRun (denote state.value).natDegree state) =
      denote state.value ∧
    ∀ bucket ∈ edfRun (denote state.value).natDegree state,
      Irreducible (denote bucket.value) :=
  edfRun_correct _ state le_rfl

end Cryptopals.GF128WordEDF
