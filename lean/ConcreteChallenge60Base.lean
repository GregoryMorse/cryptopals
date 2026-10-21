import ConcreteCurveBase
import PrattOrder
import IncrementalBabyTable

/-! The point used by the Challenge 60 executable attack, distinct from the
    point used to certify the full curve order. Its 128-bit prime-order
    period is checked in eight 16-bit Horner steps by Lean's kernel. -/
namespace Cryptopals.ConcreteCurve

def challenge60Order : Nat :=
  29246302889428143187362802287225875743

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def challenge60BasePoint : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 182 85518893674295321206118380980485522083
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 182
        85518893674295321206118380980485522083).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint1 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 91795749135263517674997460912009587882 176691179126636833904819866613429798148
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 91795749135263517674997460912009587882 176691179126636833904819866613429798148).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_1 :
    5632 • challenge60BasePoint = hornerPoint1 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint2 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 209183229171317292574762657689686704644 141809412734711061745285358715624258201
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 209183229171317292574762657689686704644 141809412734711061745285358715624258201).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_2 :
    65536 • hornerPoint1 + 41487 • challenge60BasePoint = hornerPoint2 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint3 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 204000126958009340977671521460710819767 37853307162370565558816434501901467478
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 204000126958009340977671521460710819767 37853307162370565558816434501901467478).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_3 :
    65536 • hornerPoint2 + 35884 • challenge60BasePoint = hornerPoint3 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint4 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 166052537376379606188449602967419544043 174483877658124747046107282629113809979
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 166052537376379606188449602967419544043 174483877658124747046107282629113809979).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_4 :
    65536 • hornerPoint3 + 36352 • challenge60BasePoint = hornerPoint4 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint5 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 121844974571456158203014597302196733616 229573355537106513631046080766811317372
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 121844974571456158203014597302196733616 229573355537106513631046080766811317372).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_5 :
    65536 • hornerPoint4 + 41969 • challenge60BasePoint = hornerPoint5 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint6 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 162843523827536834196272892017116476531 49072299480348580297032356792664752618
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 162843523827536834196272892017116476531 49072299480348580297032356792664752618).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_6 :
    65536 • hornerPoint5 + 37139 • challenge60BasePoint = hornerPoint6 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def hornerPoint7 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 85025601466441007190151384220601064309 78839332797567062798497395611872299040
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 85025601466441007190151384220601064309 78839332797567062798497395611872299040).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_7 :
    65536 • hornerPoint6 + 824 • challenge60BasePoint = hornerPoint7 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge60_horner_stage_8 :
    65536 • hornerPoint7 + 11551 • challenge60BasePoint = 0 := by
  decide +kernel

/-- The literal base point has the published prime period in Mathlib's
    actual elliptic-curve group; every concrete step above is kernel checked. -/
theorem challenge60_base_period :
    challenge60Order • challenge60BasePoint = 0 := by
  have prefix1 : 5632 • challenge60BasePoint = hornerPoint1 :=
    challenge60_horner_stage_1
  have prefix2 : 369140239 • challenge60BasePoint = hornerPoint2 := by
    have split : 369140239 = 65536 * 5632 + 41487 := by decide
    rw [split, Nat.mul_comm 65536 5632, add_nsmul, mul_nsmul, prefix1]
    exact challenge60_horner_stage_2
  have prefix3 : 24191974738988 • challenge60BasePoint = hornerPoint3 := by
    have split : 24191974738988 = 65536 * 369140239 + 35884 := by decide
    rw [split, Nat.mul_comm 65536 369140239, add_nsmul, mul_nsmul, prefix2]
    exact challenge60_horner_stage_3
  have prefix4 : 1585445256494353920 • challenge60BasePoint = hornerPoint4 := by
    have split : 1585445256494353920 = 65536 * 24191974738988 + 36352 := by decide
    rw [split, Nat.mul_comm 65536 24191974738988, add_nsmul, mul_nsmul, prefix3]
    exact challenge60_horner_stage_4
  have prefix5 : 103903740329613978543089 • challenge60BasePoint = hornerPoint5 := by
    have split : 103903740329613978543089 = 65536 * 1585445256494353920 + 41969 := by decide
    rw [split, Nat.mul_comm 65536 1585445256494353920, add_nsmul, mul_nsmul, prefix4]
    exact challenge60_horner_stage_5
  have prefix6 : 6809435526241581697799917843 • challenge60BasePoint = hornerPoint6 := by
    have split : 6809435526241581697799917843 = 65536 * 103903740329613978543089 + 37139 := by decide
    rw [split, Nat.mul_comm 65536 103903740329613978543089, add_nsmul, mul_nsmul, prefix5]
    exact challenge60_horner_stage_6
  have prefix7 : 446263166647768298147015415759672 • challenge60BasePoint = hornerPoint7 := by
    have split : 446263166647768298147015415759672 = 65536 * 6809435526241581697799917843 + 824 := by decide
    rw [split, Nat.mul_comm 65536 6809435526241581697799917843, add_nsmul, mul_nsmul, prefix6]
    exact challenge60_horner_stage_7
  change 29246302889428143187362802287225875743 • challenge60BasePoint = 0
  have split : 29246302889428143187362802287225875743 = 65536 * 446263166647768298147015415759672 + 11551 := by decide
  rw [split, Nat.mul_comm 65536 446263166647768298147015415759672, add_nsmul, mul_nsmul, prefix7]
  exact challenge60_horner_stage_8

theorem challenge60_base_nonzero : challenge60BasePoint ≠ 0 := by
  decide +kernel

set_option linter.style.haveILetI false in
theorem challenge60_base_exact_order :
    addOrderOf challenge60BasePoint = challenge60Order := by
  haveI : Fact challenge60Order.Prime :=
    ⟨by simpa [challenge60Order] using
      PrattOrder.prime_29246302889428143187362802287225875743⟩
  exact addOrderOf_eq_prime challenge60_base_period challenge60_base_nonzero

def challenge60AttackModulus : Nat :=
  37220200115549684379403037

/-- Twist confinement multiplies the actual prime-order base by a scalar
    coprime to that order, so the reduced base retains the entire order. -/
theorem challenge60_reduced_base_exact_order :
    addOrderOf (challenge60AttackModulus • challenge60BasePoint) =
      challenge60Order := by
  have coprime :
      (addOrderOf challenge60BasePoint).Coprime challenge60AttackModulus := by
    rw [challenge60_base_exact_order]
    decide
  rw [coprime.addOrderOf_nsmul, challenge60_base_exact_order]

/-- Given the correct signed twist residue, the host's complete additive
    baby-step/giant-step fallback recovers the exact quotient for every secret
    in the published base-subgroup range. -/
theorem challenge60_confinement_quotient_exact (secret : Nat)
    (secretWithin : secret < challenge60Order) :
    let residue := secret % challenge60AttackModulus
    let upper :=
      (challenge60Order - 1 - residue) / challenge60AttackModulus
    IncrementalBabyTable.hostBoundedAdditiveLog
      (challenge60AttackModulus • challenge60BasePoint)
      (secret • challenge60BasePoint - residue • challenge60BasePoint)
      upper = some (secret / challenge60AttackModulus) := by
  dsimp only
  have positive : 0 < challenge60AttackModulus := by decide
  have secretLe : secret ≤ challenge60Order - 1 := by omega
  have reduced :
      secret - secret % challenge60AttackModulus =
        secret / challenge60AttackModulus * challenge60AttackModulus := by
    have decomposition :
        secret % challenge60AttackModulus +
          secret / challenge60AttackModulus * challenge60AttackModulus =
          secret := by
      simpa [Nat.mul_comm] using
        Nat.mod_add_div secret challenge60AttackModulus
    omega
  have quotientWithin :
      secret / challenge60AttackModulus ≤
        (challenge60Order - 1 - secret % challenge60AttackModulus) /
          challenge60AttackModulus := by
    have subBound := Nat.sub_le_sub_right secretLe
      (secret % challenge60AttackModulus)
    have divided :
        (secret - secret % challenge60AttackModulus) /
          challenge60AttackModulus ≤
        (challenge60Order - 1 - secret % challenge60AttackModulus) /
          challenge60AttackModulus :=
      Nat.div_le_div_right subBound
    rw [reduced, Nat.mul_comm (secret / challenge60AttackModulus)
      challenge60AttackModulus,
      Nat.mul_div_cancel_left _ positive] at divided
    exact divided
  have targetValue :
      secret • challenge60BasePoint -
        (secret % challenge60AttackModulus) • challenge60BasePoint =
      (secret / challenge60AttackModulus) •
        (challenge60AttackModulus • challenge60BasePoint) := by
    have decomposition : secret =
        secret % challenge60AttackModulus +
          secret / challenge60AttackModulus * challenge60AttackModulus := by
      simpa [Nat.mul_comm] using
        (Nat.mod_add_div secret challenge60AttackModulus).symm
    calc
      secret • challenge60BasePoint -
          (secret % challenge60AttackModulus) • challenge60BasePoint =
          (secret / challenge60AttackModulus *
            challenge60AttackModulus) • challenge60BasePoint := by
        conv_lhs => lhs; rw [decomposition]
        rw [add_nsmul]
        abel
      _ = (secret / challenge60AttackModulus) •
          (challenge60AttackModulus • challenge60BasePoint) := by
        rw [Nat.mul_comm (secret / challenge60AttackModulus)
          challenge60AttackModulus, mul_nsmul]
  have upperBound :
      (challenge60Order - 1 - secret % challenge60AttackModulus) /
          challenge60AttackModulus ≤ 785764257006 := by
    have h :
        (challenge60Order - 1 - secret % challenge60AttackModulus) /
          challenge60AttackModulus ≤
        (challenge60Order - 1) / challenge60AttackModulus :=
      Nat.div_le_div_right (Nat.sub_le _ _)
    have maximum :
        (challenge60Order - 1) / challenge60AttackModulus =
          785764257006 := by decide
    exact h.trans maximum.le
  have belowOrder :
      (challenge60Order - 1 - secret % challenge60AttackModulus) /
        challenge60AttackModulus <
          orderOf (Multiplicative.ofAdd
            (challenge60AttackModulus • challenge60BasePoint)) := by
    rw [orderOf_ofAdd_eq_addOrderOf,
      challenge60_reduced_base_exact_order]
    have numeric : 785764257006 < challenge60Order := by decide
    omega
  exact IncrementalBabyTable.host_bounded_additive_log_recovers_exponent
    (challenge60AttackModulus • challenge60BasePoint)
    (secret • challenge60BasePoint -
      (secret % challenge60AttackModulus) • challenge60BasePoint)
    (secret / challenge60AttackModulus)
    ((challenge60Order - 1 - secret % challenge60AttackModulus) /
      challenge60AttackModulus)
    quotientWithin targetValue belowOrder

/-- The literal Challenge 60 secret yields this exact deterministic completion
    when the correct signed twist residue is supplied. -/
theorem challenge60_published_quotient :
    IncrementalBabyTable.hostBoundedAdditiveLog
      (challenge60AttackModulus • challenge60BasePoint)
      (21483256643308447154063720556140949517 • challenge60BasePoint -
        19391896931499632871705108 • challenge60BasePoint)
      785764257005 = some 577193474957 := by
  have recovered := challenge60_confinement_quotient_exact
    21483256643308447154063720556140949517 (by decide)
  have residue :
      21483256643308447154063720556140949517 %
        challenge60AttackModulus = 19391896931499632871705108 := by decide
  have quotient :
      21483256643308447154063720556140949517 /
        challenge60AttackModulus = 577193474957 := by decide
  have upper :
      (challenge60Order - 1 - 19391896931499632871705108) /
        challenge60AttackModulus = 785764257005 := by decide
  simpa only [residue, quotient, upper] using recovered

end Cryptopals.ConcreteCurve
