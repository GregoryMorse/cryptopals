import GCM65FallbackSolveWork65

set_option autoImplicit false

/-! A manual fixed-width charge for the actual generated homogeneous-basis
certificate called after each source packed solve. It includes the source-row
provenance replay, both one-hot minors, all vector/equation dots, range tests,
and duplicate-index scans. It charges the larger bounded operand width at
each nested loop, including list and BigInteger materialization. -/
namespace Cryptopals.GCM65HomogeneousCertificateWork65

def certificateCallBitUnits (rows rank vectors : Nat) : Nat :=
  8 * 2176 * (vectors * rows) +
  8 * (rows + 2176) * (rank * rows) +
  8 * 2176 * (rank + vectors) * (rank + vectors) +
  8 * 2176 * (rows + rank + vectors)

theorem certificate_call_bit_units_cap (rows rank vectors : Nat)
    (rowsBound : rows <= 3968)
    (rankBound : rank <= 2176)
    (vectorsBound : vectors <= 2176)
    (nullity : rank + vectors = 2176) :
    certificateCallBitUnits rows rank vectors <= 750000000000 := by
  have dots : vectors * rows <= 2176 * 3968 :=
    Nat.mul_le_mul vectorsBound rowsBound
  have replay : (rows + 2176) * (rank * rows) <=
      (3968 + 2176) * (2176 * 3968) :=
    Nat.mul_le_mul (by omega) (Nat.mul_le_mul rankBound rowsBound)
  have scans : rows + rank + vectors <= 3968 + 2176 := by omega
  have dotCost : 8 * 2176 * (vectors * rows) <=
      8 * 2176 * (2176 * 3968) :=
    Nat.mul_le_mul_left _ dots
  have replayCost : 8 * (rows + 2176) * (rank * rows) <=
      8 * (3968 + 2176) * (2176 * 3968) := by
    calc
      8 * (rows + 2176) * (rank * rows) =
          8 * ((rows + 2176) * (rank * rows)) := by ring
      _ <= 8 * ((3968 + 2176) * (2176 * 3968)) :=
        Nat.mul_le_mul_left _ replay
      _ = 8 * (3968 + 2176) * (2176 * 3968) := by ring
  have scanCost : 8 * 2176 * (rows + rank + vectors) <=
      8 * 2176 * (3968 + 2176) :=
    Nat.mul_le_mul_left _ scans
  have termBound :
      certificateCallBitUnits rows rank vectors <=
        8 * 2176 * (2176 * 3968) +
        8 * (3968 + 2176) * (2176 * 3968) +
        8 * 2176 * 2176 * 2176 +
        8 * 2176 * (3968 + 2176) := by
    unfold certificateCallBitUnits
    rw [nullity]
    omega
  omega

def allCertificateCallBitUnits (rounds : Nat)
    (rows ranks vectors : Fin rounds -> Fin 2 -> Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    certificateCallBitUnits (rows round attempt)
      (ranks round attempt) (vectors round attempt)

theorem all_certificate_call_bit_units_cap (rounds : Nat)
    (rows ranks vectors : Fin rounds -> Fin 2 -> Nat)
    (roundBound : rounds <= 127)
    (rowsBound : forall round attempt, rows round attempt <= 3968)
    (ranksBound : forall round attempt, ranks round attempt <= 2176)
    (vectorsBound : forall round attempt, vectors round attempt <= 2176)
    (nullity : forall round attempt,
      ranks round attempt + vectors round attempt = 2176) :
    allCertificateCallBitUnits rounds rows ranks vectors <=
      190500000000000 := by
  have perCall :
      allCertificateCallBitUnits rounds rows ranks vectors <=
        ∑ _round : Fin rounds, ∑ _attempt : Fin 2,
          750000000000 := by
    unfold allCertificateCallBitUnits
    apply Finset.sum_le_sum
    intro round _
    apply Finset.sum_le_sum
    intro attempt _
    exact certificate_call_bit_units_cap _ _ _
      (rowsBound round attempt) (ranksBound round attempt)
      (vectorsBound round attempt) (nullity round attempt)
  have total :
      (∑ _round : Fin rounds, ∑ _attempt : Fin 2,
        750000000000) = rounds * (2 * 750000000000) := by simp
  rw [total] at perCall
  omega

end Cryptopals.GCM65HomogeneousCertificateWork65
