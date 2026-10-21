import GF128WordEDF

/-! Composition of certified DDF buckets with the complete EDF trace splitter. -/
namespace Cryptopals.GF128WordFactorization

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD
open GF128WordFrobenius
open GF128WordEDF

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

/-- Every classified square-free bucket, including a unit bucket, has a
    complete irreducible decomposition certified by the executable EDF run. -/
theorem classifiedBucket_factorization (bucket : List Word) (degree : Nat)
    (degreePositive : 0 < degree)
    (monic : (denote bucket).Monic)
    (squarefree : Squarefree (denote bucket))
    (classified : ∀ factor : Polynomial Field,
      Irreducible factor → factor ∣ denote bucket → factor.natDegree = degree) :
    ∃ leaves : List EDFBucket,
      bucketProduct leaves = denote bucket ∧
      ∀ leaf ∈ leaves, Irreducible (denote leaf.value) := by
  by_cases positive : 0 < (denote bucket).natDegree
  · let state : EDFBucket :=
      { value := trimWords bucket
        degree := degree
        nonempty := by
          rw [trimWords_idempotent]
          exact trimWords_nonempty_of_denote_nonzero bucket monic.ne_zero
        canonical := trimWords_idempotent bucket
        monic := by simpa only [denote_trimWords] using monic
        squarefree := by simpa only [denote_trimWords] using squarefree
        degreePositive := degreePositive
        positiveDegree := by simpa only [denote_trimWords] using positive
        irreducibleDegree := by
          intro factor irreducible divides
          exact classified factor irreducible
            (by simpa only [denote_trimWords] using divides) }
    exact ⟨edfRun (denote state.value).natDegree state,
      by
        have result := (edfRun_total_certificate state).1
        change bucketProduct (edfRun (denote state.value).natDegree state) =
          denote (trimWords bucket) at result
        exact result.trans (denote_trimWords bucket),
      (edfRun_total_certificate state).2⟩
  · have zero : (denote bucket).natDegree = 0 := by omega
    have one : denote bucket = 1 := monic.natDegree_eq_zero.mp zero
    exact ⟨[], by simpa [bucketProduct] using one.symm, by simp⟩

/-- Multiplying all EDF leaves reproduces the DDF bucket product. -/
theorem classifiedBuckets_factorization (buckets : List (List Word))
    (classified : ∀ bucket ∈ buckets,
      ∃ degree : Nat, 0 < degree ∧ (denote bucket).Monic ∧
        Squarefree (denote bucket) ∧
        ∀ factor : Polynomial Field,
          Irreducible factor → factor ∣ denote bucket → factor.natDegree = degree) :
    ∃ leaves : List EDFBucket,
      bucketProduct leaves = ddfBucketProduct buckets ∧
      ∀ leaf ∈ leaves, Irreducible (denote leaf.value) := by
  induction buckets with
  | nil =>
      exact ⟨[], by simp [bucketProduct, ddfBucketProduct], by simp⟩
  | cons bucket rest inductionHypothesis =>
      obtain ⟨degree, positive, monic, squarefree, homogeneous⟩ :=
        classified bucket (by simp)
      obtain ⟨head, headProduct, headIrreducible⟩ :=
        classifiedBucket_factorization bucket degree positive monic squarefree homogeneous
      have restClassified : ∀ item ∈ rest,
          ∃ degree : Nat, 0 < degree ∧ (denote item).Monic ∧
            Squarefree (denote item) ∧
            ∀ factor : Polynomial Field,
              Irreducible factor → factor ∣ denote item → factor.natDegree = degree := by
        intro item member
        exact classified item (by simp [member])
      obtain ⟨tail, tailProduct, tailIrreducible⟩ :=
        inductionHypothesis restClassified
      refine ⟨head ++ tail, ?_, ?_⟩
      · rw [bucketProduct_append, headProduct, tailProduct]
        rfl
      · intro leaf member
        rcases List.mem_append.mp member with inHead | inTail
        · exact headIrreducible leaf inHead
        · exact tailIrreducible leaf inTail

/-- The exhaustive word-list DDF certificate and executable EDF certificate
    compose to give an irreducible factorization of a monic square-free input. -/
theorem squarefree_factorization (state : DDFState) :
    ∃ leaves : List EDFBucket,
      bucketProduct leaves = denote state.current ∧
      ∀ leaf ∈ leaves, Irreducible (denote leaf.value) := by
  let rounds := (denote state.current).natDegree
  let buckets := (ddfRun rounds state).1
  have classified : ∀ bucket ∈ buckets,
      ∃ degree : Nat, 0 < degree ∧ (denote bucket).Monic ∧
        Squarefree (denote bucket) ∧
        ∀ factor : Polynomial Field,
          Irreducible factor → factor ∣ denote bucket → factor.natDegree = degree := by
    intro bucket member
    obtain ⟨monic, squarefree⟩ :=
      ddfRun_buckets_monic_squarefree rounds state bucket member
    obtain ⟨degree, lower, _, homogeneous⟩ :=
      ddfRun_buckets_classified rounds state bucket member
    have startPositive := state.degreePositive
    exact ⟨degree, by omega, monic, squarefree, homogeneous⟩
  obtain ⟨leaves, product, irreducible⟩ :=
    classifiedBuckets_factorization buckets classified
  refine ⟨leaves, ?_, irreducible⟩
  rw [product]
  exact ddfRun_exhaustive_reconstruction state

/-- The canonical bucket's coefficient length is its mathematical degree
    plus one, so the unit-bucket branch can be decided from the word list. -/
theorem ddfBucket_length_eq_degree_add_one (state : DDFState) :
    (ddfBucket state).length = (denote (ddfBucket state)).natDegree + 1 := by
  have nonempty : trimWords (ddfBucket state) ≠ [] :=
    monicGcdWords_trim_nonempty_of_left state.current
      (frobeniusDifferenceWords state.current state.currentNonempty state.degree)
      state.currentNonempty
  have canonical : trimWords (ddfBucket state) = ddfBucket state :=
    monicGcdWords_canonical state.current
      (frobeniusDifferenceWords state.current state.currentNonempty state.degree)
  have length := canonical_length_eq_degree_add_one (ddfBucket state) nonempty
  simpa only [canonical, denote_trimWords] using length

def edfBucketRun (state : DDFState) : List EDFBucket :=
  if positive : 1 < (ddfBucket state).length then
    let bucket := fromDDFBucket state (by
      have length := ddfBucket_length_eq_degree_add_one state
      omega)
    edfRun ((trimWords bucket.value).length - 1) bucket
  else []

theorem edfBucketRun_correct (state : DDFState) :
    bucketProduct (edfBucketRun state) = denote (ddfBucket state) ∧
      ∀ bucket ∈ edfBucketRun state, Irreducible (denote bucket.value) := by
  by_cases positive : 1 < (ddfBucket state).length
  · simp only [edfBucketRun, dite_eq_left positive]
    let bucket := fromDDFBucket state (by
      have length := ddfBucket_length_eq_degree_add_one state
      omega)
    have fuel : (denote bucket.value).natDegree ≤
        (trimWords bucket.value).length - 1 := by
      have nonempty := bucket.nonempty
      have length := canonical_length_eq_degree_add_one bucket.value nonempty
      rw [denote_trimWords] at length
      omega
    exact edfRun_correct _ bucket fuel
  · simp only [edfBucketRun, dite_eq_right positive, bucketProduct]
    have length := ddfBucket_length_eq_degree_add_one state
    have zero : (denote (ddfBucket state)).natDegree = 0 := by omega
    have one : denote (ddfBucket state) = 1 :=
      (ddfBucket_monic state).natDegree_eq_zero.mp zero
    exact ⟨one.symm, by simp⟩

/-- Execute exhaustive DDF rounds and run the deterministic EDF splitter
    on each nonunit bucket, retaining only the irreducible leaves. -/
def ddfEdfRun : Nat → DDFState → List EDFBucket
  | 0, _ => []
  | rounds + 1, state =>
      edfBucketRun state ++ ddfEdfRun rounds (ddfStep state)

theorem ddfEdfRun_correct (rounds : Nat) (state : DDFState) :
    bucketProduct (ddfEdfRun rounds state) *
        denote (ddfIter rounds state).current = denote state.current ∧
      ∀ bucket ∈ ddfEdfRun rounds state,
        Irreducible (denote bucket.value) := by
  induction rounds generalizing state with
  | zero =>
      exact ⟨by simp [ddfEdfRun, ddfIter, bucketProduct], by simp [ddfEdfRun]⟩
  | succ rounds inductionHypothesis =>
      obtain ⟨headProduct, headIrreducible⟩ := edfBucketRun_correct state
      obtain ⟨tailProduct, tailIrreducible⟩ :=
        inductionHypothesis (ddfStep state)
      constructor
      · change bucketProduct (edfBucketRun state ++
          ddfEdfRun rounds (ddfStep state)) *
            denote (ddfIter rounds (ddfStep state)).current =
              denote state.current
        rw [bucketProduct_append, headProduct, mul_assoc, tailProduct]
        exact ddfStep_reconstruction state
      · intro bucket member
        change bucket ∈ edfBucketRun state ++
          ddfEdfRun rounds (ddfStep state) at member
        rcases List.mem_append.mp member with first | later
        · exact headIrreducible bucket first
        · exact tailIrreducible bucket later

theorem ddfRun_final_eq_iter (rounds : Nat) (state : DDFState) :
    (ddfRun rounds state).2 = ddfIter rounds state := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds inductionHypothesis =>
      change (ddfRun rounds (ddfStep state)).2 =
        ddfIter rounds (ddfStep state)
      exact inductionHypothesis (ddfStep state)

/-- This is an executable, degree-bounded DDF/EDF composition; its output is
    an irreducible factor list whose product is the square-free input. -/
theorem ddfEdfRun_total_certificate (state : DDFState) :
    let fuel := (trimWords state.current).length - 1
    bucketProduct (ddfEdfRun fuel state) = denote state.current ∧
      ∀ bucket ∈ ddfEdfRun fuel state,
        Irreducible (denote bucket.value) := by
  have length := canonical_length_eq_degree_add_one state.current
    state.currentNonempty
  rw [denote_trimWords] at length
  have fuelEq : (trimWords state.current).length - 1 =
      (denote state.current).natDegree := by omega
  rw [fuelEq]
  obtain ⟨product, irreducible⟩ :=
    ddfEdfRun_correct (denote state.current).natDegree state
  rw [← ddfRun_final_eq_iter,
    ddfRun_exhaustive_remainder_one state, mul_one] at product
  exact ⟨product, irreducible⟩

end Cryptopals.GF128WordFactorization
