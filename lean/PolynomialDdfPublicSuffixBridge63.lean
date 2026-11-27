import PolynomialDdfPublicExhaustion63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialDdfPublicSuffixBridge63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordFrobenius
open DdfCachedState63 DdfCachedLoop63
open PolynomialDdfPublicPrefixBridge63 PolynomialDdfPublicExhaustion63
open PolynomialWordCanonical

/-- Every nonunit bucket emitted by the public DDF recurrence has the same
    certified algebraic classification as a cached-DDF source entry. -/
theorem public_bucket_classified (rounds : Nat) (state : DDFState) :
    ∀ entry ∈ publicBuckets rounds state, Classified entry := by
  induction rounds generalizing state with
  | zero => simp [publicBuckets]
  | succ rounds ih =>
      by_cases unit : ddfBucket state = [1]
      · simp only [publicBuckets, unit, ite_true]
        exact ih (ddfStep state)
      · simp only [publicBuckets, unit, ite_false]
        intro entry member
        rcases List.mem_cons.mp member with same | later
        · subst entry
          refine ⟨ddfBucket_monic state, ddfBucket_squarefree state, ?_,
            unit, state.degreePositive, ?_⟩
          · exact monicGcdWords_canonical _ _
          · intro factor irreducible divides
            exact ddfBucket_irreducible_degree state factor irreducible divides
        · exact ih (ddfStep state) entry later

private theorem classified_nonunit (entry : DdfCachedLoop63.Entry)
    (quality : Classified entry) : ¬IsUnit (denote entry.1) := by
  obtain ⟨monic, _, canonical, nonunit, _, _⟩ := quality
  intro unit
  exact nonunit ((canonical_one_iff entry.1 canonical).mpr
    (monic.eq_one_of_isUnit unit))

private theorem classified_product_nonunit_of_cons
    (head : DdfCachedLoop63.Entry) (rest : List DdfCachedLoop63.Entry)
    (quality : Classified head) :
    ¬IsUnit (DdfCachedLoop63.product (head :: rest)) := by
  intro unit
  have divisor : denote head.1 ∣ DdfCachedLoop63.product (head :: rest) :=
    ⟨DdfCachedLoop63.product rest, rfl⟩
  exact classified_nonunit head quality (isUnit_of_dvd_unit divisor unit)

private theorem classified_product_one_nil (entries : List DdfCachedLoop63.Entry)
    (quality : ∀ entry ∈ entries, Classified entry)
    (one : DdfCachedLoop63.product entries = 1) : entries = [] := by
  cases entries with
  | nil => rfl
  | cons head rest =>
      have notUnit := classified_product_nonunit_of_cons head rest
        (quality head List.mem_cons_self)
      exact False.elim (notUnit (by rw [one]; exact isUnit_one))

private theorem classified_product_irreducible_singleton
    (entries : List DdfCachedLoop63.Entry)
    (quality : ∀ entry ∈ entries, Classified entry)
    (irreducible : Irreducible (DdfCachedLoop63.product entries)) :
    ∃ entry, entries = [entry] := by
  cases entries with
  | nil =>
      have : Irreducible (1 : Polynomial GF128WordPolynomial.Field) := by
        simpa only [DdfCachedLoop63.product] using irreducible
      exact False.elim (this.not_isUnit isUnit_one)
  | cons head rest =>
      cases rest with
      | nil => exact ⟨head, rfl⟩
      | cons second tail =>
          have headNonunit := classified_nonunit head
            (quality head List.mem_cons_self)
          have restNonunit := classified_product_nonunit_of_cons second tail
            (quality second (List.mem_cons_of_mem _ List.mem_cons_self))
          have split : IsUnit (denote head.1) ∨
              IsUnit (DdfCachedLoop63.product (second :: tail)) :=
            irreducible.isUnit_or_isUnit rfl
          exact False.elim (split.elim headNonunit restNonunit)

/-- The public DDF suffix after the cached stop is exactly the certified
    irreducible tail, or empty when that tail is the unit polynomial. -/
theorem public_suffix_eq_terminal_entry (state : State) :
    publicBuckets
        ((denote state.algebra.current).natDegree - (loop state).rounds)
        (loop state).finalState.algebra = terminalEntry state := by
  let tail := (loop state).finalState
  let rounds := (denote state.algebra.current).natDegree - (loop state).rounds
  change publicBuckets rounds tail.algebra =
    if tail.algebra.current = [1] then []
    else [(tail.algebra.current, tail.algebra.current.length - 1)]
  have quality := public_bucket_classified rounds tail.algebra
  have productEq := cached_stop_suffix_product state
  by_cases unit : tail.algebra.current = [1]
  · have one : DdfCachedLoop63.product (publicBuckets rounds tail.algebra) = 1 := by
      rw [productEq, unit, denote_one]
    have empty := classified_product_one_nil _ quality one
    simp only [unit, ite_true]
    exact empty
  · have irreducible : Irreducible (denote tail.algebra.current) :=
      tail_irreducible state unit
    have productIrreducible :
        Irreducible (DdfCachedLoop63.product (publicBuckets rounds tail.algebra)) := by
      rw [productEq]
      exact irreducible
    obtain ⟨entry, singleton⟩ :=
      classified_product_irreducible_singleton _ quality productIrreducible
    have entryQuality : Classified entry := by
      exact quality entry (singleton.symm ▸ List.mem_singleton_self entry)
    have entryPoly : denote entry.1 = denote tail.algebra.current := by
      rw [singleton] at productEq
      simpa only [DdfCachedLoop63.product, mul_one] using productEq
    have entryValue : entry.1 = tail.algebra.current :=
      canonical_injective entry.1 tail.algebra.current entryQuality.2.2.1
        tail.canonical entryPoly
    have entryDegree : entry.2 = (denote tail.algebra.current).natDegree := by
      have degree := entryQuality.2.2.2.2.2
        (denote tail.algebra.current) irreducible (by rw [entryPoly])
      exact degree.symm
    have tailLength := current_length tail
    have entryLabel : entry.2 = tail.algebra.current.length - 1 := by omega
    simp only [unit, ite_false]
    rw [singleton]
    cases entry with
    | mk value degree =>
        simp only at entryValue entryLabel
        cases entryValue
        cases entryLabel
        rfl

/-- The cached source and public degree-budget DDF now emit identical
    ordered nonunit buckets, including the final irreducible tail. -/
theorem factor_degrees_eq_public_full_run (state : State) :
    factorDegrees state =
      publicBuckets (denote state.algebra.current).natDegree state.algebra := by
  rw [PolynomialDdfPublicPrefixBridge63.factor_degrees_eq_public_prefix_tail]
  rw [PolynomialDdfPublicPrefixBridge63.public_buckets_split_at_cached_stop,
    public_suffix_eq_terminal_entry]
  rw [loop_entries_eq_public_prefix]

end Cryptopals.PolynomialDdfPublicSuffixBridge63
