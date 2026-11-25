import TonelliStepInvariant66

set_option autoImplicit false

namespace Cryptopals.TonelliRepeatedSquare66

variable {K : Type*} [Field K] [DecidableEq K]

/-- Source-shaped inner loop: test the current square, then square it and
    advance the index, using the outer exponent as finite fuel. -/
def scanAux (square : K) (index fuel : Nat) : Nat × K :=
  match fuel with
  | 0 => (index, square)
  | fuel + 1 =>
      if square = 1 then (index, square)
      else scanAux (square * square) (index + 1) fuel

def scanIndex (residue : K) (exponent : Nat) : Nat × K :=
  scanAux residue 0 exponent

/-- If a power reaches one before fuel is exhausted, the repeated-squaring
    loop returns the first such index and its square is exactly one. -/
theorem scanAux_first (residue square : K) (index fuel : Nat)
    (squarePower : square = residue ^ (2 ^ index))
    (witness : ∃ target : Nat, index ≤ target ∧
      target < index + fuel ∧ residue ^ (2 ^ target) = 1) :
    ∃ found : Nat,
      scanAux square index fuel = (found, 1) ∧
      index ≤ found ∧ found < index + fuel ∧
      residue ^ (2 ^ found) = 1 ∧
      ∀ earlier : Nat, index ≤ earlier → earlier < found →
        residue ^ (2 ^ earlier) ≠ 1 := by
  induction fuel generalizing square index with
  | zero =>
      obtain ⟨target, _, below, _⟩ := witness
      omega
  | succ fuel ih =>
      by_cases now : square = 1
      · refine ⟨index, by simp [scanAux, now], le_refl _, by omega, ?_, ?_⟩
        · simpa only [← squarePower] using now
        · intro earlier lower upper
          omega
      · obtain ⟨target, targetLower, targetUpper, targetOne⟩ := witness
        have targetLater : index + 1 ≤ target := by
          by_contra notLater
          have same : target = index := by omega
          have atIndex : residue ^ (2 ^ index) = 1 := by
            simpa only [same] using targetOne
          exact now (squarePower.trans atIndex)
        have nextPower : square * square = residue ^ (2 ^ (index + 1)) := by
          rw [squarePower, pow_succ, pow_mul, pow_two]
        have nextWitness : ∃ target : Nat, index + 1 ≤ target ∧
            target < index + 1 + fuel ∧ residue ^ (2 ^ target) = 1 :=
          ⟨target, targetLater, by omega, targetOne⟩
        obtain ⟨found, scanned, lower, upper, atFound, earlierNotOne⟩ :=
          ih (square * square) (index + 1) nextPower nextWitness
        refine ⟨found, by simpa [scanAux, now] using scanned,
          by omega, by omega, atFound, ?_⟩
        intro earlier earlierLower earlierBelow
        by_cases same : earlier = index
        · simpa [same, ← squarePower] using now
        · exact earlierNotOne earlier (by omega) earlierBelow

/-- The host inner loop cannot hit its `index >= exponent` failure guard
    under the Tonelli residue invariant. -/
theorem scanIndex_first (residue : K) (exponent : Nat)
    (notDone : residue ≠ 1)
    (residueBound : residue ^ (2 ^ (exponent - 1)) = 1) :
    ∃ found : Nat,
      scanIndex residue exponent = (found, 1) ∧
      0 < found ∧ found < exponent ∧
      residue ^ (2 ^ found) = 1 ∧
      ∀ earlier < found, residue ^ (2 ^ earlier) ≠ 1 := by
  obtain ⟨target, positive, below, atTarget, _⟩ :=
    TonelliStepInvariant66.least_index_exists residue exponent
      notDone residueBound
  obtain ⟨found, scanned, _, upper, atFound, earlierNotOne⟩ :=
    scanAux_first residue residue 0 exponent (by simp)
      ⟨target, by omega, by omega, atTarget⟩
  have foundPositive : 0 < found := by
    by_contra notPositive
    have zero : found = 0 := by omega
    have done : residue = 1 := by simpa [zero] using atFound
    exact notDone done
  exact ⟨found, scanned, foundPositive, by omega, atFound,
    fun earlier earlierBelow => earlierNotOne earlier (by omega) earlierBelow⟩

/-- Source-shaped outer loop, with fuel making termination explicit. `none`
    represents the impossible invariant-failure guard on certified inputs. -/
def runFuel : Nat → K → K → K → Nat → Option K
  | 0, root, residue, _, _ =>
      if residue = 1 then some root else none
  | fuel + 1, root, residue, factor, exponent =>
      if residue = 1 then some root
      else
        let index := (scanIndex residue exponent).1
        if index < exponent then
          let adjust := TonelliStepInvariant66.adjustment factor exponent index
          runFuel fuel (root * adjust) (residue * adjust ^ 2)
            (adjust ^ 2) index
        else none

/-- Fuel at least the starting exponent guarantees a completed source-shaped
    run, and the returned value has the previously certified abstract trace. -/
theorem runFuel_complete (exponent : Nat) :
    ∀ (fuel : Nat) (root residue factor : K),
      exponent ≤ fuel →
      residue ^ (2 ^ (exponent - 1)) = 1 →
      factor ^ (2 ^ (exponent - 1)) = -1 →
      ∃ result : K,
        runFuel fuel root residue factor exponent = some result ∧
        TonelliStepInvariant66.Run root residue factor exponent result := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
      intro fuel root residue factor fuelEnough residueBound factorBound
      by_cases done : residue = 1
      · refine ⟨root, ?_, ?_⟩
        · cases fuel <;> simp [runFuel, done]
        · simpa [done] using TonelliStepInvariant66.Run.done root factor exponent
      · obtain ⟨index, scanned, positive, below, atIndex, least⟩ :=
          scanIndex_first residue exponent done residueBound
        cases fuel with
        | zero => omega
        | succ remaining =>
            let adjust := TonelliStepInvariant66.adjustment factor exponent index
            have penultimate := TonelliStepInvariant66.least_index_penultimate
              residue index positive atIndex least
            have nextResidue := TonelliStepInvariant66.next_residue_power
              residue factor exponent index positive below penultimate factorBound
            have nextFactor := TonelliStepInvariant66.next_factor_penultimate
              factor exponent index positive below factorBound
            obtain ⟨result, computed, tail⟩ := ih index below remaining
              (root * adjust) (residue * adjust ^ 2) (adjust ^ 2)
              (by omega) nextResidue nextFactor
            refine ⟨result, ?_, TonelliStepInvariant66.Run.step root
              residue factor exponent index result positive below atIndex least tail⟩
            have scanHead : (scanIndex residue exponent).1 = index := by
              rw [scanned]
            simpa only [runFuel, done, ite_false, scanHead, below, ite_true,
              adjust] using computed

/-- The finite executable loop returns a certified square root whenever
    initialized with the Tonelli invariants and the root-square relation. -/
theorem runFuel_root_square (value root residue factor : K)
    (exponent : Nat)
    (relation : root ^ 2 = value * residue)
    (residueBound : residue ^ (2 ^ (exponent - 1)) = 1)
    (factorBound : factor ^ (2 ^ (exponent - 1)) = -1) :
    ∃ result : K,
      runFuel exponent root residue factor exponent = some result ∧
      result ^ 2 = value := by
  obtain ⟨result, computed, path⟩ := runFuel_complete exponent exponent
    root residue factor (le_refl _) residueBound factorBound
  exact ⟨result, computed,
    TonelliStepInvariant66.run_sound root residue factor exponent result
      path value relation⟩

/-- The finite executable loop follows any certified abstract trace to
    exactly the same result, provided its fuel covers the starting exponent. -/
theorem runFuel_of_Run (root residue factor : K) (exponent : Nat)
    (result : K)
    (path : TonelliStepInvariant66.Run root residue factor exponent result) :
    ∀ fuel : Nat, exponent ≤ fuel →
      runFuel fuel root residue factor exponent = some result := by
  induction path with
  | done root factor exponent =>
      intro fuel _
      cases fuel <;> simp [runFuel]
  | step root residue factor exponent index result positive below atIndex
      least tail ih =>
      intro fuel enough
      obtain ⟨found, scanned, _, _, atFound, earlierNotOne⟩ :=
        scanAux_first residue residue 0 exponent (by simp)
          ⟨index, by omega, by omega, atIndex⟩
      have foundEq : found = index := by
        by_cases lower : found < index
        · exact False.elim ((least found lower) atFound)
        · by_cases upper : index < found
          · exact False.elim ((earlierNotOne index (by omega) upper) atIndex)
          · omega
      have scanHead : (scanIndex residue exponent).1 = index := by
        unfold scanIndex
        rw [scanned, foundEq]
      have notDone : residue ≠ 1 := by
        intro done
        exact least 0 positive (by simp [done])
      cases fuel with
      | zero => omega
      | succ remaining =>
          have next := ih remaining (by omega)
          simpa only [runFuel, notDone, ite_false, scanHead, below,
            ite_true] using next

end Cryptopals.TonelliRepeatedSquare66
