import Fault66BoundedScan

/-! The source-shaped discriminating-point classifier: check the known
prefix, the current double and possible addition, then compare the next
doubling fault on the zero and one branches. `known` omits the leading one,
which is already represented by the initial `base` accumulator. -/
namespace Cryptopals.FaultOracle

variable {G : Type} [AddCommGroup G]

def classify (fault : G → G → Bool) (base : G) (known : List Bool) : Option Bool :=
  let accumulator := afterPrefix base base known
  if !oracle fault base base known then none
  else if fault accumulator accumulator then none
  else if fault (accumulator + accumulator) base then none
  else
    let zero := advance base accumulator false
    let one := advance base accumulator true
    let zeroFault := fault zero zero
    let oneFault := fault one one
    if zeroFault == oneFault then none else some (!zeroFault)

/-- A source-shaped receipt for a point targeting the zero branch. The
    known prefix and the next executed operations must be fault-free, while
    exactly the zero branch's following doubling must fault. -/
theorem classify_zero (fault : G → G → Bool) (base : G)
    (known : List Bool)
    (prefixClear : oracle fault base base known = true)
    (currentClear : fault (afterPrefix base base known)
      (afterPrefix base base known) = false)
    (additionClear : fault
      (afterPrefix base base known + afterPrefix base base known) base = false)
    (zeroFault : fault
      (advance base (afterPrefix base base known) false)
      (advance base (afterPrefix base base known) false) = true)
    (oneClear : fault
      (advance base (afterPrefix base base known) true)
      (advance base (afterPrefix base base known) true) = false) :
    classify fault base known = some false := by
  simp [classify, prefixClear, currentClear, additionClear,
    zeroFault, oneClear]

/-- The symmetric receipt targets the one branch. -/
theorem classify_one (fault : G → G → Bool) (base : G)
    (known : List Bool)
    (prefixClear : oracle fault base base known = true)
    (currentClear : fault (afterPrefix base base known)
      (afterPrefix base base known) = false)
    (additionClear : fault
      (afterPrefix base base known + afterPrefix base base known) base = false)
    (zeroClear : fault
      (advance base (afterPrefix base base known) false)
      (advance base (afterPrefix base base known) false) = false)
    (oneFault : fault
      (advance base (afterPrefix base base known) true)
      (advance base (afterPrefix base base known) true) = true) :
    classify fault base known = some true := by
  simp [classify, prefixClear, currentClear, additionClear,
    zeroClear, oneFault]

theorem oracle_prefix_clear (fault : G → G → Bool) (base : G)
    (known suffix : List Bool)
    (clear : oracle fault base base (known ++ suffix) = true) :
    oracle fault base base known = true := by
  rw [oracle_append] at clear
  simp only [Bool.and_eq_true] at clear
  exact clear.1

theorem classify_zero_from_point_receipt (fault : G → G → Bool)
    (base accumulator doubled added : G) (known : List Bool)
    (prefixClear : oracle fault base base known = true)
    (state : afterPrefix base base known = accumulator)
    (double : accumulator + accumulator = doubled)
    (add : doubled + base = added)
    (pattern : fault accumulator accumulator = false ∧
      fault doubled base = false ∧
      fault doubled doubled = true ∧
      fault added added = false) :
    classify fault base known = some false := by
  apply classify_zero fault base known prefixClear
  · simpa [state] using pattern.1
  · simpa [state, double] using pattern.2.1
  · simpa [state, advance, double] using pattern.2.2.1
  · simpa [state, advance, double, add] using pattern.2.2.2

theorem classify_one_from_point_receipt (fault : G → G → Bool)
    (base accumulator doubled added : G) (known : List Bool)
    (prefixClear : oracle fault base base known = true)
    (state : afterPrefix base base known = accumulator)
    (double : accumulator + accumulator = doubled)
    (add : doubled + base = added)
    (pattern : fault accumulator accumulator = false ∧
      fault doubled base = false ∧
      fault doubled doubled = false ∧
      fault added added = true) :
    classify fault base known = some true := by
  apply classify_one fault base known prefixClear
  · simpa [state] using pattern.1
  · simpa [state, double] using pattern.2.1
  · simpa [state, advance, double] using pattern.2.2.1
  · simpa [state, advance, double, add] using pattern.2.2.2

theorem classify_target_fault
    (fault : G → G → Bool) (base : G) (known : List Bool)
    (targeted : Bool) (found : classify fault base known = some targeted) :
    fault (advance base (afterPrefix base base known) targeted)
      (advance base (afterPrefix base base known) targeted) = true := by
  let accumulator := afterPrefix base base known
  let zero := advance base accumulator false
  let one := advance base accumulator true
  cases hp : oracle fault base base known <;>
    cases hc : fault accumulator accumulator <;>
    cases ha : fault (accumulator + accumulator) base <;>
    cases hz : fault zero zero <;>
    cases ho : fault one one <;>
    cases targeted <;>
    simp_all [classify, accumulator, zero, one]

theorem classify_no_fault_recovers_bit
    (fault : G → G → Bool) (base : G) (known : List Bool)
    (actual targeted next : Bool) (later : List Bool)
    (found : classify fault base known = some targeted)
    (clear : oracle fault base base (known ++ actual :: next :: later) = true) :
    actual = !targeted := by
  exact no_fault_recovers_bit_after_prefix fault base known actual targeted
    next later (classify_target_fault fault base known targeted found) clear

theorem classified_scan_recovers
    (fault : G → G → Bool) (known : List Bool)
    (actual next : Bool) (later : List Bool) (points : List G)
    (witness : ∃ point ∈ points, ∃ targeted,
      classify fault point known = some targeted ∧
        oracle fault point point (known ++ actual :: next :: later) = true) :
    scan (fun point => classify fault point known)
      (fun point => oracle fault point point
        (known ++ actual :: next :: later)) points = some actual := by
  exact scan_recovers_after_prefix fault known actual next later
    (fun point => classify fault point known) points
    (by
      intro point targeted found
      exact classify_target_fault fault point known targeted found)
    witness

end Cryptopals.FaultOracle
