import PaddingSeparationCount
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingPeriodicSeparation47

open PaddingIntervals PaddingSeparationCount

def liftQuery (start base modulus : Int) : Int :=
  start + (base - start) % modulus

theorem lift_query_range (start base modulus : Int)
    (positive : 0 < modulus) :
    start ≤ liftQuery start base modulus ∧
      liftQuery start base modulus < start + modulus := by
  have nonnegative := Int.emod_nonneg (base - start) (by omega : modulus ≠ 0)
  have below := Int.emod_lt_of_pos (base - start) positive
  unfold liftQuery
  omega

theorem lift_query_residue (start base modulus : Int) :
    liftQuery start base modulus % modulus = base % modulus := by
  unfold liftQuery
  calc
    (start + (base - start) % modulus) % modulus =
        (start + (base - start)) % modulus := by
          simp only [Int.add_emod, Int.emod_emod]
    _ = base % modulus := by congr 1; omega

theorem lift_query_product_residue (start base modulus value : Int) :
    (value * liftQuery start base modulus) % modulus =
      (value * base) % modulus := by
  calc
    (value * liftQuery start base modulus) % modulus =
        ((value % modulus) * (liftQuery start base modulus % modulus)) % modulus := by
          rw [Int.mul_emod]
    _ = ((value % modulus) * (base % modulus)) % modulus := by
      rw [lift_query_residue]
    _ = (value * base) % modulus :=
      (Int.mul_emod value base modulus).symm

theorem lift_query_prefix_iff (start base modulus b value : Int) :
    PrefixAccepted (value * liftQuery start base modulus) modulus b ↔
      PrefixAccepted (value * base) modulus b := by
  unfold PrefixAccepted
  rw [lift_query_product_residue]

theorem separating_query_in_period
    (message rival modulus b start base : Int)
    (positiveModulus : 0 < modulus)
    (separates : PrefixAccepted (message * base) modulus b ∧
      ¬ PrefixAccepted (rival * base) modulus b) :
    ∃ query,
      start ≤ query ∧ query < start + modulus ∧
        PrefixAccepted (message * query) modulus b ∧
        ¬ PrefixAccepted (rival * query) modulus b := by
  refine ⟨liftQuery start base modulus, ?_, ?_, ?_, ?_⟩
  · exact (lift_query_range start base modulus positiveModulus).1
  · exact (lift_query_range start base modulus positiveModulus).2
  · exact (lift_query_prefix_iff start base modulus b message).mpr separates.1
  · intro accepted
    exact separates.2
      ((lift_query_prefix_iff start base modulus b rival).mp accepted)

/-- Any full period of multipliers contains an accepted query that rejects a
fixed different candidate, under the existing exact separation-count law. -/
theorem separating_query_exists_in_every_period
    (message rival inverse modulus b start : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    ∃ query,
      start ≤ query ∧ query < start + modulus ∧
        PrefixAccepted (message * query) modulus b ∧
        ¬ PrefixAccepted (rival * query) modulus b := by
  have count := uniform_query_separation_count message rival inverse modulus b
    largeB even wide canonicalMessage canonicalRival different inverseLaw
  have nonempty : separatingQueries message rival modulus b ≠ [] := by
    intro empty
    rw [empty] at count
    simp at count
    omega
  obtain ⟨base, rest, equal⟩ := List.exists_cons_of_ne_nil nonempty
  have member : base ∈ separatingQueries message rival modulus b := by
    rw [equal]
    simp
  have properties := List.mem_filter.mp member
  have separates : PrefixAccepted (message * base) modulus b ∧
      ¬ PrefixAccepted (rival * base) modulus b := by
    simpa using properties.2
  exact separating_query_in_period message rival modulus b start base
    (by omega) separates

end Cryptopals.PaddingPeriodicSeparation47
