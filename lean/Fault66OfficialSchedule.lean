import Fault66IndexedScan
import Mathlib.Tactic

/-! The accepted official probe x-coordinates form a finite, increasing
schedule. This is the numeric side of the bounded search certificate; the
point-lift and classifier receipts are separate. -/
namespace Cryptopals.FaultOracle

def officialWitness (stage : Nat) : Nat :=
  officialX.getD stage (2 ^ 20 + 1)

def officialActual (stage : Nat) : Bool :=
  !(officialTargets.getD stage false)

def officialKnown (stage : Nat) : List Bool :=
  expectedBits officialActual stage 0

def officialOracleBits : List Bool :=
  (List.range 31).reverse.map (Nat.testBit 0xD3A5B79D)

theorem official_witness_increasing (stage : Nat) (inside : stage < 30) :
    officialWitness stage + 1 ≤ officialWitness (stage + 1) := by
  interval_cases stage <;> decide

theorem official_witness_bound (stage : Nat) (inside : stage < 30) :
    officialWitness stage ≤ 2 ^ 20 := by
  interval_cases stage <;> decide

theorem official_expected_bits :
    expectedBits officialActual 30 0 =
      officialTargets.map (fun targeted => !targeted) := by
  decide

theorem official_expected_scalar :
    2 * coefficient 1 (expectedBits officialActual 30 0) + 1 =
      0xD3A5B79D := by
  rw [official_expected_bits]
  exact official_recovered_scalar

set_option maxRecDepth 100000 in
theorem official_bits_split (stage : Nat) (inside : stage < 30) :
    officialOracleBits = officialKnown stage ++
      officialActual stage :: officialActual (stage + 1) ::
        officialOracleBits.drop (stage + 2) := by
  interval_cases stage <;> decide

theorem official_probe_sound {G : Type} [AddCommGroup G]
    (point : Nat → Option G) (fault : G → G → Bool)
    (stage : Nat) (inside : stage < 30) (x : Nat) (bit : Bool)
    (found : indexedProbe point
      (fun candidate => classify fault candidate (officialKnown stage))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      x = some bit) :
    bit = officialActual stage := by
  rw [official_bits_split stage inside] at found
  exact indexed_classifier_probe_sound point fault (officialKnown stage)
    (officialActual stage) (officialActual (stage + 1))
    (officialOracleBits.drop (stage + 2)) x bit found

/-- Once the thirty accepted x-coordinate receipts are connected to the
    point-lifting function, the entire nonfinal-bit recovery and its bounded
    cursor follow without any probabilistic assumption. -/
theorem official_recover_from_receipts {G : Type} [AddCommGroup G]
    (point : Nat → Option G) (fault : G → G → Bool)
    (accepted : ∀ stage, stage < 30 →
      indexedProbe point
        (fun candidate => classify fault candidate (officialKnown stage))
        (fun candidate => oracle fault candidate candidate officialOracleBits)
        (officialWitness stage) = some (officialActual stage)) :
    ∃ cursor,
      indexedRecover point
        (fun stage candidate => classify fault candidate (officialKnown stage))
        (fun candidate => oracle fault candidate candidate officialOracleBits)
        (2 ^ 20) 30 0 2 =
          some (officialTargets.map (fun targeted => !targeted), cursor) ∧
      cursor ≤ officialWitness 30 + 1 := by
  obtain ⟨cursor, recovered, bound⟩ :=
    indexed_recover_from_schedule point
      (fun stage candidate => classify fault candidate (officialKnown stage))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      officialActual officialWitness (2 ^ 20) 30 0 2
      (by
        intro index low high
        exact official_witness_increasing index (by omega))
      (by
        intro index low high
        exact official_witness_bound index (by omega))
      (by
        intro index low high x bit found
        exact official_probe_sound point fault index (by omega) x bit found)
      (by
        intro index low high
        exact accepted index (by omega))
      (by decide)
  refine ⟨cursor, ?_, bound⟩
  simpa only [official_expected_bits] using recovered

end Cryptopals.FaultOracle
