import SchoofNextAuxiliaryWork

set_option autoImplicit false
set_option Elab.async false

/-! Exact reached search cursors and tested intervals. Conservative
doubling endpoints are not confused with actually tested candidates. -/
namespace Cryptopals.SchoofSelectorSearchBounds

theorem raw_cursor (csharp : Bool) (previous : Int) (prime : Nat)
    (returned : (SchoofNextPrimeProgram.compute csharp previous).result = .ok prime) :
    (SchoofNextPrimeProgram.compute csharp previous).cursor = prime ∧
      (SchoofNextPrimeProgram.compute csharp previous).tested = prime-previous.toNat := by
  have properties := SchoofNextPrimeMeaning.returned_properties csharp previous prime returned
  have valid : ¬ previous < 1 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < 2*previous.toNat) := by
    rintro ⟨host, overflow⟩
    have fits := properties.2.1 host
    omega
  have accepted : (SchoofNextPrimeProgram.scan csharp (2*previous.toNat) (previous.toNat+1)).result = .ok prime := by
    simpa only [SchoofNextPrimeProgram.compute, valid, safe, ↓reduceIte] using returned
  have cursor := SchoofNextPrimeMeaning.scan_last_cursor csharp (2*previous.toNat) (previous.toNat+1) prime accepted
  simp only [SchoofNextPrimeProgram.compute, valid, safe, ↓reduceIte]
  exact ⟨cursor.1, by omega⟩

def rawCandidates (csharp : Bool) (previous : Int) : List Nat :=
  List.range' (previous.toNat+1) (SchoofNextPrimeProgram.compute csharp previous).tested

theorem raw_interval (csharp : Bool) (previous : Int) (prime candidate : Nat)
    (returned : (SchoofNextPrimeProgram.compute csharp previous).result = .ok prime) :
    candidate ∈ rawCandidates csharp previous ↔ previous.toNat < candidate ∧ candidate ≤ prime := by
  have lower := (SchoofNextPrimeMeaning.returned_properties csharp previous prime returned).2.2.2.1
  have tested := (raw_cursor csharp previous prime returned).2
  simp only [rawCandidates, tested, List.mem_range'_1]
  omega

def auxiliaryCandidates (csharp : Bool) (field : Nat) (previous : Int) : List Nat :=
  rawCandidates csharp previous ++ match (SchoofNextPrimeProgram.compute csharp previous).result with
    | .error _ => []
    | .ok prime => if prime = field then rawCandidates csharp (prime : Int) else []

theorem auxiliary_count (csharp : Bool) (field : Nat) (previous : Int) :
    (auxiliaryCandidates csharp field previous).length = SchoofNextAuxiliaryWork.candidateCount csharp field previous := by
  cases found : (SchoofNextPrimeProgram.compute csharp previous).result with
  | error reason => simp only [auxiliaryCandidates, SchoofNextAuxiliaryWork.candidateCount, found,
      List.length_append, List.length_nil, rawCandidates, List.length_range']
  | ok prime =>
      by_cases same : prime = field <;>
        simp only [auxiliaryCandidates, SchoofNextAuxiliaryWork.candidateCount, found, same, ↓reduceIte,
          List.length_append, List.length_nil, rawCandidates, List.length_range']

theorem auxiliary_interval (csharp : Bool) (field : Nat) (previous : Int) (prime candidate : Nat)
    (returned : (SchoofNextAuxiliaryProgram.compute csharp field previous).result = .ok prime) :
    candidate ∈ auxiliaryCandidates csharp field previous ↔ previous.toNat < candidate ∧ candidate ≤ prime := by
  cases found : (SchoofNextPrimeProgram.compute csharp previous).result with
  | error reason =>
      have impossible : Except.error reason = (Except.ok prime : Except SchoofNextPrimeProgram.Failure Nat) := by
        simpa only [SchoofNextAuxiliaryProgram.compute, found] using returned
      cases impossible
  | ok first =>
    have firstProperties := SchoofNextPrimeMeaning.returned_properties csharp previous first found
    have lower := firstProperties.2.2.2.1
    by_cases same : first = field
    · have secondReturned : (SchoofNextPrimeProgram.compute csharp (first : Int)).result = .ok prime := by
        simpa only [SchoofNextAuxiliaryProgram.compute, found, ite_eq_left same] using returned
      have secondProperties := SchoofNextPrimeMeaning.returned_properties csharp (first : Int) prime secondReturned
      have after := secondProperties.2.2.2.1
      simp only [Int.toNat_natCast] at after
      simp only [auxiliaryCandidates, found, ite_eq_left same, List.mem_append]
      rw [raw_interval csharp previous first candidate found, raw_interval csharp (first : Int) prime candidate secondReturned]
      simp only [Int.toNat_natCast]
      omega
    · have equal : first = prime := by
        have accepted : (Except.ok first : Except SchoofNextPrimeProgram.Failure Nat) = .ok prime := by
          simpa only [SchoofNextAuxiliaryProgram.compute, found, ite_eq_right same] using returned
        exact Except.ok.inj accepted
      subst prime
      simp only [auxiliaryCandidates, found, ite_eq_right same, List.append_nil]
      exact raw_interval csharp previous first candidate found

end Cryptopals.SchoofSelectorSearchBounds
